//! A tick may change only the fields named by the scenario. Keep stable
//! identifiers, foreign keys, timestamps and unrelated rows in the comparison.
use crate::common::BoxError;
use jiff::Timestamp;
use serde_json::{json, Value};
use tokio_postgres::Client;

#[derive(PartialEq, Debug)]
pub(super) struct State {
    pub meeting: Value,
    pub participants: Vec<Value>,
    pub breakouts: Vec<Value>,
    pub recordings: Vec<Value>,
    requests: Vec<Value>,
    leases: Vec<Value>,
    pub semantic: Vec<Value>,
    children: Vec<Value>,
    exports: Vec<Value>,
}

async fn rows(c: &Client, sql: &str, id: i64) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[&id])
        .await?
        .into_iter()
        .map(|row| Ok(serde_json::from_str(row.get::<_, &str>(0))?))
        .collect()
}

pub(super) async fn state(c: &Client, id: i64) -> Result<State, BoxError> {
    let meeting_sql = "SELECT to_jsonb(m)::text FROM meetings m WHERE id=$1";
    let meeting = c.query_one(meeting_sql, &[&id]).await?;
    let participants = rows(
        c,
        "SELECT to_jsonb(t)::text FROM meeting_participants t
                  WHERE meeting_id=$1 ORDER BY identity",
        id,
    )
    .await?;
    let breakouts = rows(
        c,
        "SELECT to_jsonb(t)::text FROM meeting_breakouts t
                  WHERE meeting_id=$1 ORDER BY id",
        id,
    )
    .await?;
    let recordings = rows(
        c,
        "SELECT to_jsonb(t)::text FROM meeting_recordings t
                  WHERE meeting_id=$1 ORDER BY id",
        id,
    )
    .await?;
    let requests = rows(
        c,
        "SELECT (to_jsonb(t)-'secret')::text FROM meeting_join_requests t
                  WHERE meeting_id=$1 ORDER BY id",
        id,
    )
    .await?;
    let leases = rows(
        c,
        "SELECT to_jsonb(t)::text FROM meeting_local_capture_leases t
                  WHERE meeting_id=$1 ORDER BY id",
        id,
    )
    .await?;
    let semantic = rows(
        c,
        "SELECT to_jsonb(t)::text FROM meeting_semantic_recordings t
                  WHERE meeting_id=$1 ORDER BY id",
        id,
    )
    .await?;
    let children = rows(c,
        "SELECT to_jsonb(t)::text FROM meeting_semantic_children t
                  WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id=$1) ORDER BY id",
        id,
    ).await?;
    let exports = rows(c,
        "SELECT to_jsonb(t)::text FROM meeting_semantic_exports t
                  WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id=$1) ORDER BY id",
        id,
    ).await?;
    Ok(State {
        meeting: serde_json::from_str(meeting.get::<_, &str>(0))?,
        participants,
        breakouts,
        recordings,
        requests,
        leases,
        semantic,
        children,
        exports,
    })
}

pub(super) async fn clock(c: &Client) -> Result<Timestamp, BoxError> {
    let raw: String = c
        .query_one("SELECT to_jsonb(clock_timestamp())::text", &[])
        .await?
        .get(0);
    Ok(serde_json::from_str::<String>(&raw)?.parse()?)
}

pub(super) struct Tick {
    pub start: Timestamp,
    pub end: Timestamp,
}

impl Tick {
    fn timestamp(&self, value: &Value) {
        let stamp: Timestamp = value
            .as_str()
            .expect("timestamp")
            .parse()
            .expect("valid timestamp");
        assert!(
            (self.start..=self.end).contains(&stamp),
            "expected a write during this tick, got {stamp}"
        );
    }
    fn written(&self, want: &mut Value, got: &Value, key: &str) {
        self.timestamp(&got[key]);
        assert_ne!(want[key], got[key], "stale {key}");
        want[key] = got[key].clone();
    }

    pub(super) async fn history(
        &self,
        c: &Client,
        case: &str,
        before: &State,
    ) -> Result<(), BoxError> {
        let meeting = before.meeting["id"].as_i64().unwrap();
        let events = rows(
            c,
            "SELECT to_jsonb(t)::text FROM drive_meet_history_events t
              WHERE meeting_id=$1 ORDER BY id",
            meeting,
        )
        .await?;
        if matches!(case, "semantic-sweep" | "semantic-export" | "drive-history") {
            let [receipt] = events.as_slice() else {
                panic!("expected one Drive receipt, got {events:?}")
            };
            assert!(receipt["id"].as_i64().is_some_and(|n| n > 0));
            self.timestamp(&receipt["created_at"]);
            assert_eq!(receipt["source_kind"], "recording.stopped");
            assert_eq!(receipt["state"], "absent");
            let recording = &before.semantic[0];
            assert_eq!(receipt["source_id"], recording["id"]);
            assert_eq!(receipt["recording_id"], recording["id"]);
            assert_eq!(receipt["actor_user_id"], recording["started_by"]);
            for field in [
                "space_id",
                "drive_node_id",
                "drive_version_id",
                "audit_id",
                "audit_action",
            ] {
                assert_eq!(receipt.get(field), Some(&Value::Null), "{field}");
            }
        } else {
            assert!(events.is_empty(), "unexpected history events {events:?}");
        }
        Ok(())
    }
}

pub(super) const UNBOUND: &str =
    "egress start never bound (gateway crash before StartRoomComposite)";
const VANISHED: &str = "egress vanished from ListEgress; no staging object found";
const SPACE_MISSING: &str = "ERROR: space not found (SQLSTATE BZ139)";

fn change(row: &mut Value, field: &str, from: &str, to: &str) {
    assert_eq!(row[field], from, "expected original {field}");
    row[field] = json!(to);
}

impl State {
    pub(super) fn transitions(mut self, case: &str, got: &State, tick: &Tick) {
        match case {
            "lobby-expiry" | "list-rooms-fails" => {
                assert_eq!(self.requests[0]["display_name"], "guest");
                change(&mut self.requests[0], "state", "pending", "expired");
                if case == "lobby-expiry" {
                    assert_eq!(self.requests[1]["display_name"], "later");
                    assert_eq!(self.requests[1]["state"], "pending");
                }
            }
            "lost-webhook-gc" => {
                change(&mut self.meeting, "state", "live", "ended");
                tick.written(&mut self.meeting, &got.meeting, "ended_at");
            }
            "captions-crashed" => {
                assert_eq!(self.meeting["settings"]["captionsOn"], true);
                self.meeting["settings"]["captionsOn"] = json!(false);
            }
            "feature-off" | "recording-ended-residue" => {
                change(&mut self.recordings[0], "state", "active", "stopping");
            }
            "recording-stale-requested" | "recording-vanished-failed" => {
                let (from, error) = if case == "recording-stale-requested" {
                    ("requested", UNBOUND)
                } else {
                    ("active", VANISHED)
                };
                let rec = &mut self.recordings[0];
                change(rec, "state", from, "failed");
                rec["error"] = json!(error);
                tick.written(rec, &got.recordings[0], "stopped_at");
            }
            "recording-vanished-complete" | "ingest-success" => {
                let rec = &mut self.recordings[0];
                let saved = &got.recordings[0];
                if case == "recording-vanished-complete" {
                    change(rec, "state", "active", "ready");
                    rec["size_bytes"] = json!(1234);
                    tick.written(rec, saved, "stopped_at");
                } else {
                    change(rec, "state", "pending_ingest", "ready");
                }
                rec["ingest_attempts"] = json!(1);
                // The linked node and version are verified independently in drive().
                for key in ["file_node_id", "version_id"] {
                    assert!(saved[key].as_i64().is_some_and(|id| id > 0));
                    rec[key] = saved[key].clone();
                }
            }
            "ingest-recording" => {
                let rec = &mut self.recordings[0];
                assert_eq!(rec["state"], "pending_ingest");
                rec["ingest_attempts"] = json!(1);
                rec["error"] = json!(SPACE_MISSING);
            }
            "ingest-exhausted" => {
                let rec = &mut self.recordings[0];
                assert_eq!(rec["ingest_attempts"], 5);
                change(rec, "state", "pending_ingest", "failed");
                rec["error"] = json!("ingest failed after 5 attempts: ");
            }
            "reap-staging" => {
                let rec = &mut self.recordings[3];
                assert_eq!(rec["egress_id"], "EG_a");
                change(rec, "state", "active", "pending_ingest");
                rec["ingest_attempts"] = json!(1);
                rec["size_bytes"] = json!(3);
                rec["error"] = json!(SPACE_MISSING);
                tick.written(rec, &got.recordings[3], "stopped_at");
            }
            "local-lease-expire" => {
                change(&mut self.leases[0], "lease_state", "live", "expired");
                change(&mut self.semantic[0], "rec_state", "active", "stopped");
                for key in ["updated_at", "stopped_at"] {
                    tick.written(&mut self.leases[0], &got.leases[0], key);
                    tick.written(&mut self.semantic[0], &got.semantic[0], key);
                }
                assert_eq!(got.leases[0]["stopped_at"], got.semantic[0]["stopped_at"]);
            }
            "semantic-sweep" => {
                change(
                    &mut self.semantic[0],
                    "package_state",
                    "DELETE_PENDING",
                    "DELETED",
                );
                tick.written(&mut self.semantic[0], &got.semantic[0], "updated_at");
                assert_eq!(self.children.len(), 2);
                for child in &mut self.children {
                    assert_eq!(child["released"], false);
                    child["released"] = json!(true);
                    child["release_generation"] = json!(1);
                }
            }
            "semantic-export" => {
                let export = &mut self.exports[0];
                change(export, "state", "pending", "failed");
                export["attempts"] = json!(1);
                export["error"]=json!("exportCompositionFailed: no qualified composition provider (server audio is evidence-pending)");
                for key in ["updated_at", "claimed_at"] {
                    tick.written(export, &got.exports[0], key);
                }
            }
            "ended-room-delete"
            | "breakout-room-gc"
            | "lost-webhook-quiet"
            | "breakout-presence-heal"
            | "breakout-absent-first-tick"
            | "captions-orphan"
            | "captions-grace"
            | "recording-stop-retry"
            | "egress-belt"
            | "egress-young"
            | "drive-history"
            | "unconfigured" => {}
            _ => panic!("missing state transition for {case}"),
        }
        assert_eq!(&self, got, "unexpected {case} changes");
    }
}
