//! Seed one isolated reconciliation scenario with the real meeting and recording states.
use super::peers::{now, Peers, SfuState};
use crate::common::BoxError;
use serde_json::Value;
use setjoin_conformance::fixture;

pub(super) async fn meeting(
    c: &tokio_postgres::Client,
    owner: i64,
    state: &str,
    created_ago: i64,
    ended_ago: Option<i64>,
) -> Result<(i64, String), BoxError> {
    let row = c
        .query_one(
            "INSERT INTO meetings(title, owner_user_id, state, created_at, ended_at, settings) \
             VALUES('meet5 worker', $1, $2, now() - make_interval(secs => $3::int), \
                    CASE WHEN $4::int IS NULL THEN NULL ELSE now() - make_interval(secs => $4::int) END, '{}'::jsonb) \
             RETURNING id, room_name::text",
            &[&owner, &state, &(created_ago as i32), &ended_ago.map(|v| v as i32)],
        )
        .await?;
    let (id, room): (i64, String) = (row.get(0), row.get(1));
    Ok((id, room))
}

async fn participant(
    c: &tokio_postgres::Client,
    meeting: i64,
    user: Option<i64>,
    identity: &str,
    role: &str,
    breakout: Option<i64>,
    left: bool,
) -> Result<(), BoxError> {
    c.execute(
        "INSERT INTO meeting_participants(meeting_id,user_id,identity,role,joined_at,left_at,breakout_id) \
         VALUES($1,$2,$3,$4, now() - interval '30 minutes', CASE WHEN $5 THEN now() - interval '20 minutes' END, $6)",
        &[&meeting, &user, &identity, &role, &left, &breakout],
    )
    .await?;
    Ok(())
}

async fn recording(
    c: &tokio_postgres::Client,
    meeting: i64,
    started_by: i64,
    state: &str,
    egress: Option<&str>,
    staging: Option<&str>,
    timing: (i32, i32),
) -> Result<(), BoxError> {
    let (age, attempts) = timing;
    c.execute(
            "INSERT INTO meeting_recordings(meeting_id,state,started_by,started_at,egress_id,staging_key,ingest_attempts) \
             VALUES($1,$2,$3, now() - make_interval(secs => $4::int), $5, $6, $7)",
            &[&meeting, &state, &started_by, &age, &egress, &staging, &attempts],
        )
        .await?;
    Ok(())
}

pub(super) async fn seed(
    case: &str,
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    peers: &Peers,
) -> Result<i64, BoxError> {
    let st = |f: &mut dyn FnMut(&mut SfuState)| f(&mut peers.lock().unwrap());
    let long = 3600;
    let id = match case {
        "lobby-expiry" => {
            let (m, room) = meeting(c, a.user, "live", 120, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            c.execute("INSERT INTO meeting_join_requests(meeting_id,display_name,state,expires_at) VALUES($1,'guest','pending', now() - interval '1 minute')", &[&m]).await?;
            c.execute("INSERT INTO meeting_join_requests(meeting_id,display_name,state,expires_at) VALUES($1,'later','pending', now() + interval '10 minutes')", &[&m]).await?;
            st(&mut |s| s.rooms = vec![room.clone()]);
            m
        }
        "ended-room-delete" | "unconfigured" => {
            let (m, room) = meeting(c, a.user, "ended", long, Some(60)).await?;
            st(&mut |s| s.rooms = vec![room.clone()]);
            m
        }
        "breakout-room-gc" => {
            let (m, _room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            let (_bid, broom): (i64, String) = {
                let r = c.query_one("INSERT INTO meeting_breakouts(meeting_id,idx,state,closed_at) VALUES($1,1,'closed', now() - interval '5 minutes') RETURNING id, room_name::text", &[&m]).await?;
                (r.get(0), r.get(1))
            };
            st(&mut |s| s.rooms = vec![broom.clone()]);
            m
        }
        "lost-webhook-gc" | "lost-webhook-quiet" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                true,
            )
            .await?;
            c.execute("UPDATE meeting_participants SET left_at = now() - interval '30 minutes' WHERE meeting_id=$1", &[&m]).await?;
            if case == "lost-webhook-quiet" {
                st(&mut |s| s.rooms = vec![room.clone()]);
            }
            m
        }
        "breakout-presence-heal" | "breakout-absent-first-tick" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            let r = c.query_one("INSERT INTO meeting_breakouts(meeting_id,idx,state) VALUES($1,1,'open') RETURNING id, room_name::text", &[&m]).await?;
            let (bid, broom): (i64, String) = (r.get(0), r.get(1));
            let ident = format!("u:{}", b.user);
            participant(c, m, Some(b.user), &ident, "member", Some(bid), false).await?;
            st(&mut |s| {
                s.rooms = vec![room.clone(), broom.clone()];
                if case == "breakout-presence-heal" {
                    // assigned to the breakout, present in the main room
                    s.participants.insert(room.clone(), vec![ident.clone()]);
                }
            });
            m
        }
        "captions-crashed" | "captions-orphan" | "captions-grace" => {
            let since = if case == "captions-grace" {
                "now() + interval '5 minutes'"
            } else {
                "now() - interval '10 minutes'"
            };
            let (state, ended) = if case == "captions-orphan" {
                ("ended", Some(600))
            } else {
                ("live", None)
            };
            let (m, room) = meeting(c, a.user, state, long, ended).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            let on = case != "captions-orphan";
            c.execute(
                &format!("UPDATE meetings SET settings = jsonb_build_object('captionsOn', $2::boolean, 'captionsSince', ({since})::text) WHERE id=$1"),
                &[&m, &on],
            )
            .await?;
            st(&mut |s| {
                s.rooms = vec![room.clone()];
                if case == "captions-orphan" {
                    s.asr_rooms = vec![room.clone()];
                }
            });
            m
        }
        "recording-ended-residue" | "recording-stop-retry" => {
            let (state, ended) = if case == "recording-ended-residue" {
                ("ended", Some(30))
            } else {
                ("live", None)
            };
            let (m, room) = meeting(c, a.user, state, long, ended).await?;
            let rec_state = if case == "recording-stop-retry" {
                "stopping"
            } else {
                "active"
            };
            recording(
                c,
                m,
                a.user,
                rec_state,
                Some("EG_one"),
                Some("meet-egress/1-x.mp4"),
                (600, 0),
            )
            .await?;
            st(&mut |s| {
                s.rooms = vec![room.clone()];
                s.egress = vec![("EG_one".into(), 1, (now() - 600) * 1_000_000_000)];
            });
            m
        }
        "recording-stale-requested" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            recording(c, m, a.user, "requested", None, None, (600, 0)).await?;
            st(&mut |s| s.rooms = vec![room.clone()]);
            m
        }
        "recording-vanished-failed" | "recording-vanished-complete" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            let key = "meet-egress/9-vanish.mp4";
            recording(c, m, a.user, "active", Some("EG_gone"), Some(key), (600, 0)).await?;
            st(&mut |s| {
                s.rooms = vec![room.clone()];
                if case == "recording-vanished-complete" {
                    s.objects.insert(key.into(), (vec![7u8; 1234], now() - 100));
                }
            });
            m
        }
        "egress-belt" | "egress-young" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            let started = if case == "egress-young" {
                now() - 10
            } else {
                now() - 900
            };
            st(&mut |s| {
                s.rooms = vec![room.clone()];
                s.egress = vec![
                    ("EG_stray".into(), 1, started * 1_000_000_000),
                    ("EG_done".into(), 3, 0),
                ];
            });
            m
        }
        "local-lease-expire" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            st(&mut |s| s.rooms = vec![room.clone()]);
            // The lease/recording rows come from the reducers' own tables.
            seed_local_lease(c, m, a.user).await?;
            m
        }
        "semantic-sweep" | "semantic-export" | "drive-history" => {
            let (m, room) = meeting(c, a.user, "live", long, None).await?;
            participant(
                c,
                m,
                Some(a.user),
                &format!("u:{}", a.user),
                "host",
                None,
                false,
            )
            .await?;
            let (rec_state, package) = match case {
                "semantic-sweep" => ("stopped", "DELETE_PENDING"),
                _ => ("stopped", "ACTIVE"),
            };
            let rec: i64 = c
                .query_one(
                    "INSERT INTO meeting_semantic_recordings(meeting_id, started_by, rec_state, package_state, deletion_generation, stopped_at) VALUES($1,$2,$3,$4,1,now()) RETURNING id",
                    &[&m, &a.user, &rec_state, &package],
                )
                .await?
                .get(0);

            if case == "semantic-sweep" {
                for child in ["manifest.json", "timeline.ndjson"] {
                    c.execute(
                        "INSERT INTO meeting_semantic_children(recording_id, child) VALUES($1,$2)",
                        &[&rec, &child],
                    )
                    .await?;
                }
            }
            if case == "semantic-export" {
                c.execute(
                    "INSERT INTO meeting_semantic_exports(recording_id, generation) VALUES($1,1)",
                    &[&rec],
                )
                .await?;
            }
            st(&mut |s| s.rooms = vec![room.clone()]);
            m
        }
        "feature-off" => {
            let (m, room) = meeting(c, a.user, "ended", long, Some(60)).await?;
            recording(c, m, a.user, "active", Some("EG_one"), None, (600, 0)).await?;
            st(&mut |s| s.rooms = vec![room.clone()]);
            m
        }
        "list-rooms-fails" => {
            let (m, room) = meeting(c, a.user, "ended", long, Some(60)).await?;
            c.execute("INSERT INTO meeting_join_requests(meeting_id,display_name,state,expires_at) VALUES($1,'guest','pending', now() - interval '1 minute')", &[&m]).await?;
            st(&mut |s| {
                s.rooms = vec![room.clone()];
                s.fail_list_rooms = true;
            });
            m
        }
        "ingest-recording" | "ingest-exhausted" | "ingest-success" => {
            let m = if case == "ingest-success" {
                // The real reducer provisions the chat channel and Drive space the ingest needs.
                let created: Value = serde_json::from_str(
                    &c.query_one(
                        "SELECT meeting_create($1,'meet5 ingest',NULL,NULL,NULL,NULL,true)::text",
                        &[&a.user],
                    )
                    .await?
                    .get::<_, String>(0),
                )?;
                let m = created["meetingId"].as_i64().unwrap();
                c.execute("UPDATE meetings SET state='ended', ended_at = now() - interval '1 minute' WHERE id=$1", &[&m]).await?;
                m
            } else {
                meeting(c, a.user, "ended", long, Some(60)).await?.0
            };
            let key = "meet-egress/5-ingest.mp4";
            let attempts = if case == "ingest-exhausted" { 5 } else { 0 };
            let size: usize = if case == "ingest-success" {
                9_000_000
            } else {
                5000
            };
            recording(
                c,
                m,
                a.user,
                "pending_ingest",
                Some("EG_in"),
                Some(key),
                (900, attempts),
            )
            .await?;
            st(&mut |s| {
                s.objects.insert(
                    key.into(),
                    (
                        (0..size as u32).map(|i| (i % 251) as u8).collect(),
                        now() - 100,
                    ),
                );
            });
            m
        }
        "reap-staging" => {
            let (m, _room) = meeting(c, a.user, "ended", long, Some(60)).await?;
            recording(
                c,
                m,
                a.user,
                "ready",
                Some("EG_r"),
                Some("meet-egress/1-ready.mp4"),
                (900, 0),
            )
            .await?;
            recording(
                c,
                m,
                a.user,
                "failed",
                Some("EG_f1"),
                Some("meet-egress/2-old-failed.mp4"),
                (900, 0),
            )
            .await?;
            recording(
                c,
                m,
                a.user,
                "failed",
                Some("EG_f2"),
                Some("meet-egress/3-new-failed.mp4"),
                (900, 0),
            )
            .await?;
            recording(
                c,
                m,
                a.user,
                "active",
                Some("EG_a"),
                Some("meet-egress/4-active.mp4"),
                (900, 0),
            )
            .await?;
            st(&mut |s| {
                let week = 8 * 24 * 3600;
                for (k, age) in [
                    ("meet-egress/1-ready.mp4", 100),
                    ("meet-egress/2-old-failed.mp4", week),
                    ("meet-egress/3-new-failed.mp4", 100),
                    ("meet-egress/4-active.mp4", week),
                    ("meet-egress/6-orphan-old.mp4", week),
                    ("meet-egress/7-orphan-new.mp4", 100),
                    ("other/untouched.bin", week),
                ] {
                    s.objects.insert(k.into(), (vec![1, 2, 3], now() - age));
                }
            });
            m
        }
        other => return Err(format!("unknown case {other}").into()),
    };
    Ok(id)
}

async fn seed_local_lease(
    c: &tokio_postgres::Client,
    meeting: i64,
    owner: i64,
) -> Result<(), BoxError> {
    let rec: i64 = c
        .query_one(
            "INSERT INTO meeting_semantic_recordings(meeting_id, started_by, rec_state) VALUES($1,$2,'active') RETURNING id",
            &[&meeting, &owner],
        )
        .await
        .map_err(|e| format!("semantic recording seed: {e}"))?
        .get(0);

    c.execute(
        "INSERT INTO meeting_local_capture_leases(meeting_id,recording_id,device_id,lease_state,generation,surfaces,producer,heartbeat_seconds,expires_at,started_by) \
         VALUES($1,$2,'dev','live',1,'[\"audio\"]'::jsonb,'{}'::jsonb,10, now() - interval '1 minute',$3)",
        &[&meeting, &rec, &owner],
    )
    .await
    .map_err(|e| format!("lease seed: {e}"))?;
    Ok(())
}
