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
    lease_batches: Mutex<Vec<i32>>,
    fail_lease_expiry: AtomicBool,
    ingested: Mutex<Vec<(i64, i64, String, i64)>>,
    finalized: Mutex<Vec<(i64, i64)>>,
    failed_unbound_called: AtomicBool,
    stale_requests: Result<Vec<i64>, String>,
    recording_state: &'static str,
    semantic_pending: bool,
    breakouts: Result<Vec<OpenBreakout>, String>,
    initial_assignments: Mutex<Option<Vec<BreakoutAssignment>>>,
    assignments: Result<Vec<BreakoutAssignment>, String>,
    main_room: Result<Option<String>, String>,
    main_version: String,
    mark_left: Result<(), String>,
    stale: Option<Result<Vec<StaleLiveMeeting>, String>>,
    failed_finish: Option<&'static str>,
    captions: Mutex<Vec<CaptionsMeeting>>,
    fail_clear: AtomicBool,
}

impl MockDb {
    fn new(enabled: bool) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            enabled: AtomicBool::new(enabled),
            lobby_expired: AtomicBool::new(false),
            lease_batches: Mutex::new(Vec::new()),
            fail_lease_expiry: AtomicBool::new(false),
            ingested: Mutex::new(Vec::new()),
            finalized: Mutex::new(Vec::new()),
            failed_unbound_called: AtomicBool::new(false),
            stale_requests: Ok(Vec::new()),
            recording_state: "active",
            semantic_pending: true,
            breakouts: Ok(Vec::new()),
            initial_assignments: Mutex::new(None),
            assignments: Ok(Vec::new()),
            main_room: Ok(None),
            main_version: "1".into(),
            mark_left: Ok(()),
            stale: None,
            failed_finish: None,
            captions: Mutex::new(Vec::new()),
            fail_clear: AtomicBool::new(false),
        }
    }
}

impl MeetWorkerStore for MockDb {
    fn meet_enabled(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async { Ok(self.enabled.load(Ordering::Relaxed)) })
    }
    fn expire_local_capture_leases(&self, batch: i32) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.lease_batches.lock().unwrap().push(batch);
            if self.fail_lease_expiry.swap(false, Ordering::Relaxed) {
                return Err("lease sweep unavailable".into());
            }
            Ok(())
        })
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
        Box::pin(async { self.stale_requests.clone() })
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
                state: self.recording_state.into(),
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
        Box::pin(async {
            if let Some(rows) = self.initial_assignments.lock().unwrap().take() {
                return Ok(rows);
            }
            self.assignments.clone()
        })
    }
    fn mark_participant_left<'a>(
        &'a self,
        observed: &'a BreakoutAssignment,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            self.events.lock().unwrap().push(format!(
                "left:{}:{}",
                observed.meeting_id, observed.identity
            ));
            self.mark_left.clone().map(|()| true)
        })
    }
    fn main_room_participant<'a>(
        &'a self,
        observed: &'a BreakoutAssignment,
    ) -> BoxFuture<'a, Result<Option<MainRoomParticipant>, String>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("lookup:{}", observed.meeting_id));
            Ok(self
                .main_room
                .clone()?
                .map(|room_name| MainRoomParticipant {
                    room_name,
                    version: self.main_version.clone(),
                }))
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
    fn finish_meeting_if_stale<'a>(
        &'a self,
        observed: &'a StaleLiveMeeting,
        age: i32,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            assert_eq!(age, 600);
            let room = observed.room_name.as_str();
            self.events.lock().unwrap().push(format!("finished:{room}"));
            if self.failed_finish == Some(room) {
                return Err("finish unavailable".into());
            }
            Ok(true)
        })
    }
    fn list_meetings_with_captions_on(
        &self,
    ) -> BoxFuture<'_, Result<Vec<CaptionsMeeting>, String>> {
        Box::pin(async { Ok(self.captions.lock().unwrap().clone()) })
    }
    fn clear_captions_if_unchanged<'a>(
        &'a self,
        observed: &'a CaptionsMeeting,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if self.fail_clear.swap(false, Ordering::Relaxed) {
                return Err("caption transition unavailable".into());
            }
            let mut captions = self.captions.lock().unwrap();
            let before = captions.len();
            captions.retain(|row| row != observed);
            Ok(captions.len() != before)
        })
    }
    fn list_orphaned_captions_sessions<'a>(
        &'a self,
        _: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<OrphanedCaptionsSession>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn local_capture_lease_expiry_retries_without_meet_livekit_or_storage() {
    let db = MockDb::new(false);
    db.fail_lease_expiry.store(true, Ordering::Relaxed);
    let runner = MeetReconcileRunner::<_, MockStore>::new(db, LiveKit::unconfigured(), None);
    runner.tick().await;
    assert_eq!(*runner.db.lease_batches.lock().unwrap(), [50]);
    runner.tick().await;
    assert_eq!(*runner.db.lease_batches.lock().unwrap(), [50, 50]);
    assert!(!runner.db.lobby_expired.load(Ordering::Relaxed));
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
    asr: bool,
    handle: impl Fn(&str, serde_json::Value) -> (u16, &'static str) + Send + Sync + 'static,
) -> (LiveKit, tokio::task::JoinHandle<()>) {
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::{convert::Infallible, sync::Arc};

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("ws://{address}");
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
                    let json = if body.is_empty() {
                        serde_json::Value::Null
                    } else {
                        serde_json::from_slice(&body).unwrap()
                    };
                    let (status, json) = handle(parts.uri.path(), json);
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
                .keep_alive(false)
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    });
    let livekit = LiveKit::new("test-key", "test-secret", &url, egress, false);
    let livekit = if asr {
        livekit.with_asr(&format!("http://{address}"), "asr")
    } else {
        livekit
    };
    (livekit, peer)
}

#[tokio::test]
async fn egress_start_without_timestamps_survives_the_first_sweep() {
    let calls = std::sync::Arc::new(Mutex::new(Vec::new()));
    let log = calls.clone();
    let (livekit, peer) = livekit_peer(true, false, move |path, body| {
        if path == "/twirp/livekit.Egress/ListEgress" {
            return (
                200,
                r#"{"items":[
                    {"egressId":"EG_starting"},
                    {"egressId":"EG_recording","startedAt":"1"},
                    {"egressId":"EG_orphan","startedAt":"1"}
                ]}"#,
            );
        }
        log.lock().unwrap().push((path.to_owned(), body));
        (200, "{}")
    })
    .await;
    let runner = MeetReconcileRunner::<_, MockStore>::new(MockDb::new(false), livekit, None);
    runner.tick().await;
    peer.abort();
    assert_eq!(
        *calls.lock().unwrap(),
        [(
            "/twirp/livekit.Egress/StopEgress".to_owned(),
            serde_json::json!({"egressId": "EG_orphan"})
        )]
    );
}

#[tokio::test]
async fn stale_request_lookup_failure_does_not_skip_a_committed_recording_stop() {
    let mut db = MockDb::new(false);
    db.stale_requests = Err("lookup unavailable".into());
    db.recording_state = "stopping";
    let calls = std::sync::Arc::new(Mutex::new(Vec::new()));
    let log = calls.clone();
    let (livekit, peer) = livekit_peer(true, false, move |path, body| {
        if path == "/twirp/livekit.Egress/ListEgress" {
            return (
                200,
                r#"{"items":[{"egressId":"EG_recording","status":"EGRESS_ACTIVE"}]}"#,
            );
        }
        log.lock().unwrap().push((path.to_owned(), body));
        (200, "{}")
    })
    .await;
    let runner = MeetReconcileRunner::<_, MockStore>::new(db, livekit, None);
    runner.tick().await;
    peer.abort();
    assert_eq!(
        *calls.lock().unwrap(),
        [(
            "/twirp/livekit.Egress/StopEgress".to_owned(),
            serde_json::json!({"egressId": "EG_recording"})
        )]
    );
    assert!(runner.db.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn invalid_staging_sizes_prevent_completion_and_ingest_until_retry() {
    const ACTIVE: &str = "meet-egress/42-room.mp4";
    const PENDING: &str = "meet-egress/7-room.mp4";
    let (livekit, peer) = livekit_peer(true, false, |path, _| {
        assert_eq!(path, "/twirp/livekit.Egress/ListEgress");
        (200, r#"{"items":[]}"#)
    })
    .await;
    let store = MockStore::new();
    for key in [ACTIVE, PENDING] {
        store
            .objects
            .lock()
            .unwrap()
            .insert(key.into(), b"abc".to_vec());
    }
    let mut runner = MeetReconcileRunner::new(MockDb::new(false), livekit, Some(store));
    for size in [0, i64::MAX as u64 + 1] {
        runner.store.as_mut().unwrap().advertised_size = Some(size);
        runner.tick().await;
        assert!(runner.db.events.lock().unwrap().is_empty());
        assert!(runner.db.ingested.lock().unwrap().is_empty());
        let objects = runner.store.as_ref().unwrap().objects.lock().unwrap();
        assert_eq!(objects[ACTIVE].as_slice(), b"abc");
        assert_eq!(objects[PENDING].as_slice(), b"abc");
    }
    runner.store.as_mut().unwrap().advertised_size = None;
    runner.tick().await;
    peer.abort();
    let events = runner.db.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&events[0]).unwrap(),
        serde_json::json!({"status":"EGRESS_COMPLETE","fileResults":[{"size":"3"}]})
    );
    let ingested = runner.db.ingested.lock().unwrap();
    assert_eq!(ingested.len(), 1);
    assert_eq!(ingested[0].3, 3);
}

#[tokio::test]
async fn vanished_egress_needs_confirmed_absence_before_recording_failure() {
    let (livekit, peer) = livekit_peer(true, false, |path, _| {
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
    let (livekit, peer) = livekit_peer(false, false, move |path, body| match path {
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
        let (livekit, peer) = livekit_peer(false, false, move |path, body| {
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
            version: "1".into(),
        }]);
        db.main_room = Ok(Some("main".into()));
        sweep
    }

    // One real tick, with exact room reads checked outside the peer task.
    async fn tick(&self, rooms: Reply, participants: &[(&str, Reply)]) -> Vec<String> {
        self.tick_with_removals(rooms, participants, &[]).await
    }

    async fn tick_with_removals(
        &self,
        rooms: Reply,
        participants: &[(&str, Reply)],
        removals: &[(&str, &str)],
    ) -> Vec<String> {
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
            for (room, identity) in removals {
                wire.replies.push_back((200, "{}"));
                expected.push((
                    "/twirp/livekit.RoomService/RemoveParticipant".into(),
                    serde_json::json!({"room": room, "identity": identity}),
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
async fn breakout_eviction_requires_the_same_assignment_after_polling() {
    let mut sweep = RoomSweep::breakout().await;
    let initial = sweep.runner.db.assignments.clone().unwrap();
    let mut moved = initial[0].clone();
    moved.breakout_id = None;
    moved.version = "2".into();
    let mut rejoined = initial[0].clone();
    rejoined.version = "3".into();
    let both = [("main", PRESENT), ("child", PRESENT)];
    for current in [
        Ok(vec![moved]),
        Ok(vec![rejoined]),
        Ok(Vec::new()),
        Err("lookup failed".into()),
    ] {
        sweep.runner.db.initial_assignments = Mutex::new(Some(initial.clone()));
        sweep.runner.db.assignments = current;
        assert!(sweep.tick(OPEN, &both).await.is_empty());
    }
    sweep.runner.db.assignments = Ok(initial);
    assert!(sweep
        .tick_with_removals(OPEN, &both, &[("main", "alex")])
        .await
        .is_empty());
}

#[tokio::test]
async fn breakout_assignment_cannot_resolve_a_child_in_another_meeting() {
    let mut sweep = RoomSweep::breakout().await;
    let children = sweep.runner.db.breakouts.as_mut().unwrap();
    children.push(OpenBreakout {
        id: 10,
        meeting_id: 43,
        room_name: "other-child".into(),
        main_room_name: "other-main".into(),
    });
    sweep.runner.db.assignments.as_mut().unwrap()[0].breakout_id = Some(10);
    let rooms = [
        ("main", PRESENT),
        ("child", EMPTY),
        ("other-main", EMPTY),
        ("other-child", EMPTY),
    ];
    assert!(sweep.tick(OPEN, &rooms).await.is_empty());
}

#[tokio::test]
async fn breakout_move_evicts_only_the_stale_room_on_each_side_of_reassignment() {
    let mut sweep = RoomSweep::breakout().await;
    let both = [("main", PRESENT), ("child", PRESENT)];
    assert!(sweep
        .tick_with_removals(OPEN, &both, &[("main", "alex")])
        .await
        .is_empty());

    let seat = &mut sweep.runner.db.assignments.as_mut().unwrap()[0];
    seat.breakout_id = None;
    seat.version = "2".into();
    assert!(sweep
        .tick_with_removals(OPEN, &both, &[("child", "alex")])
        .await
        .is_empty());
}

#[tokio::test]
async fn revocation_fences_a_racing_admit_and_evicts_only_the_admitted_meeting() {
    use setjoin_contracts::ids::{ActorId, MeetingId};
    use setjoin_meet::lobby_guest_policy::{
        Admission, Applicant, Decision, Error, Identity, Lobby, MeetingPolicy,
    };

    let sweep = RoomSweep::new().await;
    let parent = "00000000-0000-4000-8000-000000000001";
    let child = "00000000-0000-4000-8000-000000000002";
    let other = "00000000-0000-4000-8000-000000000003";
    let first = MeetingId::new(1).unwrap();
    let second = MeetingId::new(2).unwrap();
    let host = ActorId::new(1).unwrap();
    let user = ActorId::new(42).unwrap();
    let applicant = || Applicant::Authenticated {
        user,
        verified_tenant_domain: None,
    };
    let now = std::time::Instant::now();
    let mut lobby = Lobby::default();
    for (meeting, room, children) in [(first, parent, &[child][..]), (second, other, &[])] {
        let policy = MeetingPolicy::new(host, &[], &[], false, room, children).unwrap();
        lobby.apply_policy(meeting, policy).unwrap();
    }
    let mut knock = |meeting| {
        let Admission::Waiting(k) = lobby.request(meeting, applicant(), now).unwrap() else {
            panic!("expected moderation");
        };
        k.id
    };
    let admitted = knock(first);
    let pending = knock(second);
    lobby
        .decide(first, host, admitted, Decision::Admit, now)
        .unwrap();
    assert!(lobby.is_admitted(first, Identity::User(user)));

    let livekit = &sweep.runner.livekit;
    let removal = lobby.revoke(Identity::User(user), async |room, identity| {
        livekit
            .remove_participant(room, identity)
            .await
            .map_err(|_| ())
    });
    // The competing decision loses even before the first network call.
    assert!(!lobby.is_admitted(first, Identity::User(user)));
    assert_eq!(
        lobby.decide(second, host, pending, Decision::Admit, now),
        Err(Error::StaleKnock)
    );
    assert_eq!(lobby.request(first, applicant(), now), Err(Error::Revoked));
    sweep
        .wire
        .lock()
        .unwrap()
        .replies
        .extend([OFFLINE, (200, "{}")]);
    assert_eq!(removal.await, Err(Error::EvictionFailed));
    assert_eq!(lobby.request(second, applicant(), now), Err(Error::Revoked));
    assert_eq!(
        sweep.wire.lock().unwrap().requests,
        [parent, child].map(|room| (
            "/twirp/livekit.RoomService/RemoveParticipant".to_owned(),
            serde_json::json!({"room": room, "identity": "u:42"})
        ))
    );
}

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
async fn closing_a_breakout_restarts_the_grace_period_for_a_rewritten_assignment() {
    let mut sweep = RoomSweep::breakout().await;
    assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());
    sweep.runner.db.breakouts = Ok(Vec::new());
    sweep.runner.db.main_version = "2".into();
    assert_eq!(sweep.tick(CLOSED, &[("main", EMPTY)]).await, ["lookup:42"]);
    assert_eq!(
        sweep.tick(CLOSED, &[("main", EMPTY)]).await,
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
            version: "1".into(),
        },
        BreakoutAssignment {
            meeting_id: 42,
            identity: "blair".into(),
            breakout_id: Some(99),
            version: "1".into(),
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
    assert_eq!(sweep.tick(OFFLINE, &[]).await, ["stale:600"]);
    assert_eq!(sweep.tick(CLOSED, &[]).await, ["stale:600"]);

    sweep.runner.db.stale = Some(Ok(vec![
        meeting(41, "first"),
        meeting(42, "main"),
        meeting(43, "second"),
    ]));
    sweep.runner.db.failed_finish = Some("first");
    for invalid in [
        OFFLINE,
        (206, "{}"),
        (200, r#"{"rooms":["#),
        (200, r#"{"rooms":[{"name":"other"},{}]}"#),
        (200, r#"{"rooms":[],"error":"partial"}"#),
    ] {
        assert_eq!(sweep.tick(invalid, &[]).await, ["stale:600"]);
    }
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
    assert_eq!(
        sweep.tick((200, "{}"), &[]).await,
        ["stale:600", "finished:first", "finished:main"]
    );
}

#[tokio::test]
async fn partial_participant_lists_cannot_stamp_a_rejoined_member() {
    let mut sweep = RoomSweep::breakout().await;
    assert!(sweep.tick(OPEN, BOTH_EMPTY).await.is_empty());
    for invalid in [
        (206, "{}"),
        (200, r#"{"participants":[{"identity":"other"},null]}"#),
        (200, r#"{"participants":[],"participants":[]}"#),
    ] {
        assert!(sweep
            .tick(OPEN, &[("main", EMPTY), ("child", invalid)])
            .await
            .is_empty());
    }
    // The rejoin replaced the row even though the participant identity is unchanged.
    sweep.runner.db.assignments.as_mut().unwrap()[0].version = "2".into();
    let absent = [("main", (200, "{}")), ("child", (200, "{}"))];
    assert!(sweep.tick(OPEN, &absent).await.is_empty());
    assert_eq!(sweep.tick(OPEN, &absent).await, ["left:42:alex"]);
}

#[tokio::test]
async fn captions_survive_unconfigured_asr_failures_and_restarts_until_confirmed_absent() {
    let db = MockDb::new(true);
    let caption = CaptionsMeeting {
        id: 42,
        room_name: "main".into(),
        observed_since: Some("1970-01-01T00:00:01.000001Z".into()),
        since: Some(1.000001),
    };
    db.captions.lock().unwrap().push(caption.clone());
    let (livekit, offline) = livekit_peer(false, false, |_, _| CLOSED).await;
    let runner = MeetReconcileRunner::<_, MockStore>::new(db, livekit, None);
    runner.tick().await;
    assert_eq!(
        runner.db.captions.lock().unwrap().as_slice(),
        std::slice::from_ref(&caption)
    );
    offline.abort();

    let replies = [
        OFFLINE,
        (206, r#"{"rooms":[]}"#),
        (200, "{}"),
        (200, r#"{"rooms":["other",null]}"#),
        (200, r#"{"rooms":["other"]"#),
        (200, r#"{"rooms":["main"]}"#),
        (200, r#"{"rooms":[]}"#),
        (200, r#"{"rooms":[]}"#),
    ];
    let pending = std::sync::Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
    let wire = pending.clone();
    let (livekit, peer) = livekit_peer(false, true, move |path, _| match path {
        "/twirp/livekit.RoomService/ListRooms" => CLOSED,
        "/status" => wire.lock().unwrap().pop_front().unwrap(),
        _ => panic!("unexpected service call: {path}"),
    })
    .await;
    let runner = MeetReconcileRunner::<_, MockStore>::new(runner.db, livekit, None);
    for _ in 0..6 {
        runner.tick().await;
        assert_eq!(
            runner.db.captions.lock().unwrap().as_slice(),
            std::slice::from_ref(&caption)
        );
    }
    runner.db.fail_clear.store(true, Ordering::Relaxed);
    runner.tick().await;
    assert_eq!(*runner.db.captions.lock().unwrap(), [caption]);
    runner.tick().await;
    assert!(runner.db.captions.lock().unwrap().is_empty());
    assert!(pending.lock().unwrap().is_empty());
    peer.abort();
}

#[tokio::test]
async fn partial_egress_responses_never_publish_a_missing_recording() {
    for invalid in [
        (206, "{}"),
        (200, r#"{"items":[{"egressId":"other"},{}]}"#),
        (
            200,
            r#"{"items":[{"egressId":"EG_recording","status":3,"roomName":"active-room","room_name":"other"}]}"#,
        ),
        (200, r#"{"items":null}"#),
        OFFLINE,
    ] {
        let first = AtomicBool::new(true);
        let (livekit, peer) = livekit_peer(true, false, move |path, _| {
            assert_eq!(path, "/twirp/livekit.Egress/ListEgress");
            if first.swap(false, Ordering::Relaxed) {
                invalid
            } else {
                (200, "{}")
            }
        })
        .await;
        let runner = MeetReconcileRunner::new(MockDb::new(false), livekit, Some(MockStore::new()));
        runner.tick().await;
        assert!(runner.db.events.lock().unwrap().is_empty());
        runner.tick().await;
        assert_eq!(runner.db.events.lock().unwrap().len(), 1);
        peer.abort();
    }
}
