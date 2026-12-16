use setjoin_meet::{livekit::LiveKit, worker::*};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{collections::HashMap, sync::Mutex};

struct MockStore {
    stat_failed: AtomicBool,
    advertised_size: Option<u64>,
    objects: Mutex<HashMap<String, Vec<u8>>>,
    removed: Mutex<Vec<String>>,
}

impl MockStore {
    fn new() -> Self {
        Self {
            stat_failed: AtomicBool::new(false),
            advertised_size: None,
            objects: Mutex::new(HashMap::new()),
            removed: Mutex::new(Vec::new()),
        }
    }
}

impl MeetObjectStore for MockStore {
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move {
            if self.stat_failed.load(Ordering::Relaxed) {
                return Err("lookup unavailable".to_owned());
            }
            Ok(self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .map(|b| self.advertised_size.unwrap_or(b.len() as u64)))
        })
    }
    fn read_range<'a>(
        &'a self,
        key: &'a str,
        offset: u64,
        len: u64,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let guard = self.objects.lock().unwrap();
            let data = guard.get(key).ok_or_else(|| "missing".to_owned())?;
            let start = offset as usize;
            let end = if self.advertised_size.is_some() {
                data.len()
            } else {
                (start + len as usize).min(data.len())
            };
            Ok(data[start..end].to_vec())
        })
    }
    fn put_temp<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_owned(), bytes.to_vec());
            Ok(())
        })
    }
    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.objects.lock().unwrap().remove(key);
            self.removed.lock().unwrap().push(key.to_owned());
            Ok(())
        })
    }
    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        canonical_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut g = self.objects.lock().unwrap();
            let v = g
                .get(temp_key)
                .cloned()
                .ok_or_else(|| "missing".to_owned())?;
            g.insert(canonical_key.to_owned(), v);
            Ok(())
        })
    }
    fn list_with_modified<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, i64)>, String>> {
        Box::pin(async move {
            let keys = self
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .map(|k| (k.clone(), 0i64))
                .collect();
            Ok(keys)
        })
    }
}

struct MockDb {
    events: Mutex<Vec<String>>,
    enabled: AtomicBool,
    lobby_expired: AtomicBool,
    ingested: Mutex<Vec<(i64, i64, String, i64)>>,
    finalized: Mutex<Vec<(i64, i64)>>,
    failed_unbound_called: AtomicBool,
    semantic_pending: bool,
    breakouts: Result<Vec<OpenBreakout>, String>,
    assignments: Result<Vec<BreakoutAssignment>, String>,
    main_room: Result<Option<String>, String>,
    mark_left: Result<(), String>,
    stale: Option<Result<Vec<StaleLiveMeeting>, String>>,
    failed_finish: Option<&'static str>,
}

impl MockDb {
    fn new(enabled: bool) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            enabled: AtomicBool::new(enabled),
            lobby_expired: AtomicBool::new(false),
            ingested: Mutex::new(Vec::new()),
            finalized: Mutex::new(Vec::new()),
            failed_unbound_called: AtomicBool::new(false),
            semantic_pending: true,
            breakouts: Ok(Vec::new()),
            assignments: Ok(Vec::new()),
            main_room: Ok(None),
            mark_left: Ok(()),
            stale: None,
            failed_finish: None,
        }
    }
}

impl MeetWorkerStore for MockDb {
    fn meet_enabled(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async { Ok(self.enabled.load(Ordering::Relaxed)) })
    }
    fn expire_local_capture_leases(&self, _batch: i32) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn expire_lobby_requests(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async {
            self.lobby_expired.store(true, Ordering::Relaxed);
            Ok(())
        })
    }
    fn list_ended_meeting_rooms(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async { Ok(vec!["ended".to_owned()]) })
    }
    fn list_closed_breakout_rooms(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn flip_ended_recordings_stopping(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn fail_unbound_stopping_recordings(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async {
            self.failed_unbound_called.store(true, Ordering::Relaxed);
            Ok(())
        })
    }
    fn list_stale_requested_recordings(&self, _: i32) -> BoxFuture<'_, Result<Vec<i64>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn bind_egress_failed<'a>(&'a self, _: i64, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn list_reconcilable_recordings(
        &self,
        _: i32,
    ) -> BoxFuture<'_, Result<Vec<ReconcileRecording>, String>> {
        Box::pin(async {
            Ok(vec![ReconcileRecording {
                id: 42,
                state: "active".into(),
                egress_id: "EG_recording".into(),
                staging_key: Some("meet-egress/42-room.mp4".into()),
                room_name: "active-room".into(),
            }])
        })
    }
    fn record_egress_ended<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        info: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.events.lock().unwrap().push(info.into());
            Ok(())
        })
    }
    fn list_ingest_candidates(&self) -> BoxFuture<'_, Result<Vec<IngestCandidate>, String>> {
        Box::pin(async {
            Ok(vec![IngestCandidate {
                id: 7,
                meeting_id: 9,
                owner_user_id: 3,
                staging_key: "meet-egress/7-room.mp4".into(),
                ingest_attempts: 0,
                title: "Standup".into(),
                started_micros: 1_700_000_000_000_000,
            }])
        })
    }
    fn mark_recording_ingest_exhausted(&self, _: i64) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn bump_ingest_attempts(&self, _: i64) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn set_recording_error<'a>(&'a self, _: i64, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn ensure_meeting_space(&self, _: i64) -> BoxFuture<'_, Result<i64, String>> {
        Box::pin(async { Ok(42) })
    }
    fn commit_drive_chunk<'a>(
        &'a self,
        store: &'a dyn MeetObjectStore,
        _: i64,
        space: i64,
        temp_key: &'a str,
        sha256: &'a str,
        _: i32,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            store
                .promote(temp_key, &format!("drive/s{space}/{sha256}"))
                .await
        })
    }
    fn ingest_drive_version<'a>(
        &'a self,
        owner: i64,
        space: i64,
        recording_id: i64,
        name: &'a str,
        _: &'a str,
        total_bytes: i64,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.ingested.lock().unwrap().push((
                owner,
                space,
                format!("{recording_id}:{name}"),
                total_bytes,
            ));
            Ok(())
        })
    }
    fn recording_state_by_staging_key<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        Box::pin(async { Ok(Some("pending_ingest".into())) })
    }
    fn list_semantic_delete_pending(
        &self,
        _: i64,
    ) -> BoxFuture<'_, Result<Vec<SemanticPending>, String>> {
        Box::pin(async {
            if !self.semantic_pending {
                return Ok(Vec::new());
            }
            Ok(vec![SemanticPending {
                id: 11,
                generation: 2,
            }])
        })
    }
    fn list_unreleased_semantic_children(
        &self,
        _: i64,
    ) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async { Ok(vec!["c1".into()]) })
    }
    fn release_semantic_child<'a>(
        &'a self,
        _: i64,
        _: &'a str,
        _: i64,
    ) -> BoxFuture<'a, Result<Option<bool>, String>> {
        Box::pin(async { Ok(Some(false)) })
    }
    fn finalize_semantic_package(&self, id: i64, gen: i64) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.finalized.lock().unwrap().push((id, gen));
            Ok(())
        })
    }
    fn list_semantic_export_candidates(
        &self,
        _: i64,
    ) -> BoxFuture<'_, Result<Vec<SemanticExportCandidate>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn claim_semantic_export(
        &self,
        _: i64,
        _: i64,
    ) -> BoxFuture<'_, Result<SemanticExportClaim, String>> {
        Box::pin(async {
            Ok(SemanticExportClaim {
                claimable: false,
                exhausted: false,
            })
        })
    }
    fn complete_semantic_export<'a>(
        &'a self,
        _: i64,
        _: i64,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn list_drive_history_candidates<'a>(
        &'a self,
        _: &'a str,
        _: i64,
    ) -> BoxFuture<'a, Result<Vec<i64>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn emit_drive_history<'a>(&'a self, _: &'a str, _: i64) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn list_open_breakouts(&self) -> BoxFuture<'_, Result<Vec<OpenBreakout>, String>> {
        Box::pin(async { self.breakouts.clone() })
    }
    fn list_active_breakout_assignments(
        &self,
    ) -> BoxFuture<'_, Result<Vec<BreakoutAssignment>, String>> {
        Box::pin(async { self.assignments.clone() })
    }
    fn mark_participant_left<'a>(
        &'a self,
        meeting: i64,
        identity: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("left:{meeting}:{identity}"));
            self.mark_left.clone()
        })
    }
    fn meeting_room_name(&self, meeting: i64) -> BoxFuture<'_, Result<Option<String>, String>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("lookup:{meeting}"));
            self.main_room.clone()
        })
    }
    fn list_stale_live_meetings(
        &self,
        age: i32,
    ) -> BoxFuture<'_, Result<Vec<StaleLiveMeeting>, String>> {
        Box::pin(async move {
            let Some(rows) = &self.stale else {
                return Ok(Vec::new());
            };
            self.events.lock().unwrap().push(format!("stale:{age}"));
            rows.clone()
        })
    }
    fn emit_room_finished<'a>(&'a self, room: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.events.lock().unwrap().push(format!("finished:{room}"));
            if self.failed_finish == Some(room) {
                return Err("finish unavailable".into());
            }
            Ok(())
        })
    }
    fn list_meetings_with_captions_on(
        &self,
    ) -> BoxFuture<'_, Result<Vec<CaptionsMeeting>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn clear_captions_flag(&self, _: i64) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn notify_captions_off<'a>(&'a self, _: i64, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn list_orphaned_captions_sessions<'a>(
        &'a self,
        _: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<OrphanedCaptionsSession>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn tick_runs_unconditional_ingest_and_semantic_sweep_when_meet_disabled() {
    let store = MockStore::new();
    store
        .objects
        .lock()
        .unwrap()
        .insert("meet-egress/7-room.mp4".into(), b"mp4-bytes".to_vec());
    let db = MockDb::new(false);
    let runner = MeetReconcileRunner::new(db, LiveKit::unconfigured(), Some(store));
    runner.tick().await;
    assert!(runner.db.failed_unbound_called.load(Ordering::Relaxed));
    assert!(!runner.db.lobby_expired.load(Ordering::Relaxed));
    assert_eq!(runner.db.finalized.lock().unwrap().as_slice(), &[(11, 2)]);
    let ingested = runner.db.ingested.lock().unwrap();
    assert_eq!(ingested.len(), 1);
    assert_eq!(ingested[0].0, 3);
    assert_eq!(ingested[0].1, 42);
    assert_eq!(ingested[0].3, 9);
}

#[tokio::test]
async fn bad_range_length_keeps_the_recording_pending_and_staged() {
    const KEY: &str = "meet-egress/7-room.mp4";
    for actual in [b"abc".as_slice(), b"abcde".as_slice()] {
        let mut store = MockStore::new();
        store.advertised_size = Some(4);
        store
            .objects
            .lock()
            .unwrap()
            .insert(KEY.into(), actual.to_vec());
        let runner =
            MeetReconcileRunner::new(MockDb::new(false), LiveKit::unconfigured(), Some(store));
        runner.tick().await;
        assert!(runner.db.ingested.lock().unwrap().is_empty());
        let objects = runner.store.as_ref().unwrap().objects.lock().unwrap();
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[KEY], actual);
    }
}

async fn livekit_peer(
    egress: bool,
    handle: impl Fn(&str, serde_json::Value) -> (u16, &'static str) + Send + Sync + 'static,
) -> (LiveKit, tokio::task::JoinHandle<()>) {
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::{convert::Infallible, sync::Arc};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let handle = Arc::new(handle);
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let handle = handle.clone();
            let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let handle = handle.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = body.collect().await.unwrap().to_bytes();
                    let (status, json) =
                        handle(parts.uri.path(), serde_json::from_slice(&body).unwrap());
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(bytes::Bytes::from_static(json.as_bytes())))
                            .unwrap(),
                    )
                }
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    });
    (
        LiveKit::new("test-key", "test-secret", &url, egress, false),
        peer,
    )
}

#[tokio::test]
async fn vanished_egress_needs_confirmed_absence_before_recording_failure() {
    let (livekit, peer) = livekit_peer(true, |path, _| {
        assert_eq!(path, "/twirp/livekit.Egress/ListEgress");
        (200, r#"{"items":[]}"#)
    })
    .await;
    let store = MockStore::new();
    store.stat_failed.store(true, Ordering::Relaxed);
    let mut runner = MeetReconcileRunner::new(MockDb::new(false), livekit, Some(store));
    runner.tick().await;
    assert!(runner.db.events.lock().unwrap().is_empty());
    runner.store = None;
    runner.tick().await;
    assert!(runner.db.events.lock().unwrap().is_empty());
    runner.store = Some(MockStore::new());
    runner.tick().await;
    let events = runner.db.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&events[0]).unwrap()["status"],
        "EGRESS_FAILED"
    );
    peer.abort();
}

#[tokio::test]
async fn failed_eviction_retries_live_ended_rooms_only() {
    use std::sync::Arc;
    let live = Arc::new(Mutex::new(vec!["ended", "ongoing"]));
    let rooms = live.clone();
    let offline = AtomicBool::new(true);
    let (livekit, peer) = livekit_peer(false, move |path, body| match path {
        "/twirp/livekit.RoomService/ListRooms" => {
            (200, r#"{"rooms":[{"name":"ended"},{"name":"ongoing"}]}"#)
        }
        "/twirp/livekit.RoomService/DeleteRoom" => {
            if offline.swap(false, Ordering::Relaxed) {
                return (503, r#"{"code":"unavailable"}"#);
            }
            rooms.lock().unwrap().retain(|r| body["room"] != *r);
            (200, "{}")
        }
        _ => (404, "{}"),
    })
    .await;
    let runner = MeetReconcileRunner::<_, MockStore>::new(MockDb::new(true), livekit, None);
    runner.tick().await;
    assert_eq!(*live.lock().unwrap(), ["ended", "ongoing"]);
    runner.tick().await;
    assert_eq!(*live.lock().unwrap(), ["ongoing"]);
    peer.abort();
}

type Reply = (u16, &'static str);
const OPEN: Reply = (200, r#"{"rooms":[{"name":"main"},{"name":"child"}]}"#);
const CLOSED: Reply = (200, r#"{"rooms":[{"name":"main"}]}"#);
const EMPTY: Reply = (200, r#"{"participants":[]}"#);
const PRESENT: Reply = (200, r#"{"participants":[{"identity":"alex"}]}"#);
const OFFLINE: Reply = (503, r#"{"code":"unavailable"}"#);

#[derive(Default)]
struct RoomWire {
    replies: std::collections::VecDeque<Reply>,
    requests: Vec<(String, serde_json::Value)>,
}

struct RoomSweep {
    runner: MeetReconcileRunner<MockDb, MockStore>,
    wire: std::sync::Arc<Mutex<RoomWire>>,
    peer: tokio::task::JoinHandle<()>,
}

impl Drop for RoomSweep {
    fn drop(&mut self) {
        self.peer.abort();
    }
}

impl RoomSweep {
    async fn new() -> Self {
        let wire = std::sync::Arc::new(Mutex::new(RoomWire::default()));
        let observed = wire.clone();
        let (livekit, peer) = livekit_peer(false, move |path, body| {
            let mut log = observed.lock().unwrap();
            log.requests.push((path.to_owned(), body));
            log.replies.pop_front().unwrap_or(OFFLINE)
        })
        .await;
        let mut db = MockDb::new(true);
        db.semantic_pending = false;
        let runner = MeetReconcileRunner::new(db, livekit, None);
        Self { runner, wire, peer }
    }

    async fn breakout() -> Self {
        let mut sweep = Self::new().await;
        let db = &mut sweep.runner.db;
        db.breakouts = Ok(vec![OpenBreakout {
            id: 9,
            meeting_id: 42,
            room_name: "child".into(),
            main_room_name: "main".into(),
        }]);
        db.assignments = Ok(vec![BreakoutAssignment {
            meeting_id: 42,
            identity: "alex".into(),
            breakout_id: Some(9),
        }]);
        db.main_room = Ok(Some("main".into()));
        sweep
    }

    // One real tick, with exact room reads checked outside the peer task.
    async fn tick(&self, rooms: Reply, participants: &[(&str, Reply)]) -> Vec<String> {
        let mut expected = vec![(
            "/twirp/livekit.RoomService/ListRooms".into(),
            serde_json::json!({}),
        )];
        {
            let mut wire = self.wire.lock().unwrap();
            wire.replies.push_back(rooms);
            for (room, reply) in participants {
                wire.replies.push_back(*reply);
                expected.push((
                    "/twirp/livekit.RoomService/ListParticipants".into(),
                    serde_json::json!({"room": room}),
                ));
            }
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), self.runner.tick())
            .await
            .expect("local room sweep timed out");
        let mut wire = self.wire.lock().unwrap();
        assert_eq!(std::mem::take(&mut wire.requests), expected);
        assert!(wire.replies.is_empty());
        std::mem::take(&mut *self.runner.db.events.lock().unwrap())
    }
}

const BOTH_EMPTY: &[(&str, Reply)] = &[("main", EMPTY), ("child", EMPTY)];

#[tokio::test]
async fn rejoining_resets_absence_and_a_failed_stamp_retries_on_the_next_tick() {
    let mut sweep = RoomSweep::breakout().await;
    assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());
    let rejoined = [("main", OFFLINE), ("child", PRESENT)];
    assert!(sweep.tick(OPEN, &rejoined).await.is_empty());
    assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());

    sweep.runner.db.mark_left = Err("write unavailable".into());
    assert_eq!(sweep.tick(OPEN, BOTH_EMPTY).await, ["left:42:alex"]);
    sweep.runner.db.mark_left = Ok(());
    assert_eq!(sweep.tick(OPEN, BOTH_EMPTY).await, ["left:42:alex"]);
    sweep.runner.db.breakouts = Ok(Vec::new());
    assert!(sweep.tick(CLOSED, &[]).await.is_empty());
}

#[tokio::test]
async fn a_closed_breakout_retries_the_main_room_check_until_absence_is_recorded() {
    let mut sweep = RoomSweep::breakout().await;
    assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());
    sweep.runner.db.breakouts = Ok(Vec::new());

    sweep.runner.db.main_room = Err("lookup unavailable".into());
    assert_eq!(sweep.tick(CLOSED, &[]).await, ["lookup:42"]);
    sweep.runner.db.main_room = Ok(Some("main".into()));
    assert_eq!(
        sweep.tick(CLOSED, &[("main", OFFLINE)]).await,
        ["lookup:42"]
    );

    let absent = [("main", EMPTY)];
    sweep.runner.db.mark_left = Err("write unavailable".into());
    assert_eq!(
        sweep.tick(CLOSED, &absent).await,
        ["lookup:42", "left:42:alex"]
    );
    sweep.runner.db.mark_left = Ok(());
    assert_eq!(
        sweep.tick(CLOSED, &absent).await,
        ["lookup:42", "left:42:alex"]
    );
    assert!(sweep.tick(CLOSED, &[]).await.is_empty());
}

#[tokio::test]
async fn closed_breakout_forgets_a_returned_participant_or_a_missing_meeting() {
    for exists in [true, false] {
        let mut sweep = RoomSweep::breakout().await;
        assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());
        sweep.runner.db.breakouts = Ok(Vec::new());
        let main = [("main", PRESENT)];
        let expected = if exists {
            &main[..]
        } else {
            sweep.runner.db.main_room = Ok(None);
            &[]
        };
        assert_eq!(sweep.tick(CLOSED, expected).await, ["lookup:42"]);
        assert!(sweep.tick(CLOSED, &[]).await.is_empty());
    }
}

#[tokio::test]
async fn failed_room_and_assignment_reads_do_not_consume_an_absence() {
    let mut sweep = RoomSweep::breakout().await;
    sweep.runner.db.assignments = Ok(vec![
        BreakoutAssignment {
            meeting_id: 42,
            identity: "alex".into(),
            breakout_id: None,
        },
        BreakoutAssignment {
            meeting_id: 42,
            identity: "blair".into(),
            breakout_id: Some(99),
        },
    ]);
    assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());
    let open = std::mem::replace(&mut sweep.runner.db.breakouts, Err("rooms offline".into()));
    assert!(sweep.tick(OPEN, &[]).await.is_empty());
    sweep.runner.db.breakouts = open;
    let assignments = std::mem::replace(
        &mut sweep.runner.db.assignments,
        Err("assignments offline".into()),
    );
    assert!(sweep.tick(OPEN, &[]).await.is_empty());
    sweep.runner.db.assignments = assignments;
    // Only the known main-room assignment has two observations.
    assert_eq!(sweep.tick(OPEN, BOTH_EMPTY).await, ["left:42:alex"]);
}

#[tokio::test]
async fn missed_webhook_requires_a_room_list_and_one_failed_finish_does_not_block_another() {
    let mut sweep = RoomSweep::new().await;
    let meeting = |id, room: &str| StaleLiveMeeting {
        id,
        room_name: room.into(),
    };
    sweep.runner.db.stale = Some(Err("stale query offline".into()));
    assert!(sweep.tick(OFFLINE, &[]).await.is_empty());
    assert_eq!(sweep.tick(CLOSED, &[]).await, ["stale:600"]);

    sweep.runner.db.stale = Some(Ok(vec![
        meeting(41, "first"),
        meeting(42, "main"),
        meeting(43, "second"),
    ]));
    sweep.runner.db.failed_finish = Some("first");
    assert_eq!(
        sweep.tick(CLOSED, &[]).await,
        ["stale:600", "finished:first", "finished:second"]
    );

    sweep.runner.db.failed_finish = None;
    sweep.runner.db.stale = Some(Ok(vec![meeting(41, "first"), meeting(42, "main")]));
    assert_eq!(
        sweep.tick(CLOSED, &[]).await,
        ["stale:600", "finished:first"]
    );
}
