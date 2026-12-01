//! `meet-reconcile` (#410): the Meet reconcile sweep, mirroring frozen Go's
//! `meet.Worker` leg for leg over injected [`MeetWorkerStore`] and
//! [`MeetObjectStore`] traits (no `WorkerPool`/`WorkerTx` inside `setjoin-meet`).

use crate::livekit::LiveKit;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::Mutex,
    time::Duration,
};

pub const NAME: &str = "meet-reconcile";
/// Go's `workerInterval`.
pub const INTERVAL: Duration = Duration::from_secs(60);
pub const REQUESTED_GRACE: i64 = 120;
const MAX_INGEST_ATTEMPTS: i32 = 5;
const STAGING_KEEP_FAILED: i64 = 7 * 24 * 3600;
pub const STALE_WINDOW_SECS: i64 = 600;
const CAPTIONS_GRACE: f64 = 60.0;
pub const BATCH: i64 = 16;
const CHUNK: u64 = 4 * 1024 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileRecording {
    pub id: i64,
    pub state: String,
    pub egress_id: String,
    pub staging_key: Option<String>,
    pub room_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestCandidate {
    pub id: i64,
    pub meeting_id: i64,
    pub owner_user_id: i64,
    pub staging_key: String,
    pub ingest_attempts: i32,
    pub title: String,
    pub started_micros: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticPending {
    pub id: i64,
    pub generation: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticExportCandidate {
    pub recording_id: i64,
    pub generation: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticExportClaim {
    pub claimable: bool,
    pub exhausted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenBreakout {
    pub id: i64,
    pub meeting_id: i64,
    pub room_name: String,
    pub main_room_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakoutAssignment {
    pub meeting_id: i64,
    pub identity: String,
    pub breakout_id: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleLiveMeeting {
    pub id: i64,
    pub room_name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaptionsMeeting {
    pub id: i64,
    pub room_name: String,
    pub since: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OrphanedCaptionsSession {
    pub room_name: String,
    pub state: String,
    pub since: Option<f64>,
}

/// Narrow object-store boundary required by `MeetReconcile`.
pub trait MeetObjectStore: Send + Sync {
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>>;
    fn read_range<'a>(
        &'a self,
        key: &'a str,
        offset: u64,
        len: u64,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;
    fn put_temp<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), String>>;
    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        canonical_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn list_with_modified<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, i64)>, String>>;
}

/// Narrow worker-store boundary implemented by `WorkerSupervisor` / gateway
/// over `WorkerPool` + `WorkerTx`, keeping PG pool types out of `setjoin-meet`.
pub trait MeetWorkerStore: Send + Sync {
    fn meet_enabled(&self) -> BoxFuture<'_, Result<bool, String>>;
    fn expire_local_capture_leases(&self, batch: i32) -> BoxFuture<'_, Result<(), String>>;
    fn expire_lobby_requests(&self) -> BoxFuture<'_, Result<(), String>>;
    fn list_ended_meeting_rooms(&self) -> BoxFuture<'_, Result<Vec<String>, String>>;
    fn list_closed_breakout_rooms(&self) -> BoxFuture<'_, Result<Vec<String>, String>>;
    fn flip_ended_recordings_stopping(&self) -> BoxFuture<'_, Result<(), String>>;
    fn fail_unbound_stopping_recordings(&self) -> BoxFuture<'_, Result<(), String>>;
    fn list_stale_requested_recordings(
        &self,
        grace_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<i64>, String>>;
    fn bind_egress_failed<'a>(
        &'a self,
        recording_id: i64,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn list_reconcilable_recordings(
        &self,
        grace_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<ReconcileRecording>, String>>;
    fn record_egress_ended<'a>(
        &'a self,
        room: &'a str,
        egress_id: &'a str,
        info_json: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn list_ingest_candidates(&self) -> BoxFuture<'_, Result<Vec<IngestCandidate>, String>>;
    fn mark_recording_ingest_exhausted(&self, id: i64) -> BoxFuture<'_, Result<(), String>>;
    fn bump_ingest_attempts(&self, id: i64) -> BoxFuture<'_, Result<(), String>>;
    fn set_recording_error<'a>(
        &'a self,
        id: i64,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn ensure_meeting_space(&self, meeting_id: i64) -> BoxFuture<'_, Result<i64, String>>;
    fn commit_drive_chunk<'a>(
        &'a self,
        store: &'a dyn MeetObjectStore,
        owner: i64,
        space: i64,
        temp_key: &'a str,
        sha256: &'a str,
        size: i32,
    ) -> BoxFuture<'a, Result<(), String>>;
    #[allow(clippy::too_many_arguments)]
    fn ingest_drive_version<'a>(
        &'a self,
        owner: i64,
        space: i64,
        recording_id: i64,
        name: &'a str,
        whole_sha256: &'a str,
        total_bytes: i64,
        manifest_json: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn recording_state_by_staging_key<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, String>>;
    fn list_semantic_delete_pending(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<SemanticPending>, String>>;
    fn list_unreleased_semantic_children(
        &self,
        recording_id: i64,
    ) -> BoxFuture<'_, Result<Vec<String>, String>>;
    fn release_semantic_child<'a>(
        &'a self,
        recording_id: i64,
        child: &'a str,
        generation: i64,
    ) -> BoxFuture<'a, Result<Option<bool>, String>>;
    fn finalize_semantic_package(
        &self,
        recording_id: i64,
        generation: i64,
    ) -> BoxFuture<'_, Result<(), String>>;
    fn list_semantic_export_candidates(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<SemanticExportCandidate>, String>>;
    fn claim_semantic_export(
        &self,
        recording_id: i64,
        generation: i64,
    ) -> BoxFuture<'_, Result<SemanticExportClaim, String>>;
    fn complete_semantic_export<'a>(
        &'a self,
        recording_id: i64,
        generation: i64,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn list_drive_history_candidates<'a>(
        &'a self,
        kind: &'a str,
        limit: i64,
    ) -> BoxFuture<'a, Result<Vec<i64>, String>>;
    fn emit_drive_history<'a>(
        &'a self,
        kind: &'a str,
        source_id: i64,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn list_open_breakouts(&self) -> BoxFuture<'_, Result<Vec<OpenBreakout>, String>>;
    fn list_active_breakout_assignments(
        &self,
    ) -> BoxFuture<'_, Result<Vec<BreakoutAssignment>, String>>;
    fn mark_participant_left<'a>(
        &'a self,
        meeting_id: i64,
        identity: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn meeting_room_name(&self, meeting_id: i64) -> BoxFuture<'_, Result<Option<String>, String>>;
    fn list_stale_live_meetings(
        &self,
        stale_window_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<StaleLiveMeeting>, String>>;
    fn emit_room_finished<'a>(&'a self, room: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn list_meetings_with_captions_on(&self)
        -> BoxFuture<'_, Result<Vec<CaptionsMeeting>, String>>;
    fn clear_captions_flag(&self, meeting_id: i64) -> BoxFuture<'_, Result<(), String>>;
    fn notify_captions_off<'a>(
        &'a self,
        meeting_id: i64,
        bot_identity: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn list_orphaned_captions_sessions<'a>(
        &'a self,
        rooms: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<OrphanedCaptionsSession>, String>>;
}

pub struct MeetReconcileRunner<DB, S> {
    pub db: DB,
    pub livekit: LiveKit,
    pub store: Option<S>,
    absent: Mutex<HashMap<String, (i64, String)>>,
}

fn warn(what: &str, error: impl std::fmt::Display) {
    eprintln!("meet worker: {what}: {error}");
}

impl<DB: MeetWorkerStore, S: MeetObjectStore> MeetReconcileRunner<DB, S> {
    pub fn new(db: DB, livekit: LiveKit, store: Option<S>) -> Self {
        Self {
            db,
            livekit,
            store,
            absent: Mutex::new(HashMap::new()),
        }
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
        }
    }

    /// One sweep. Public: the oracle drives exactly one tick.
    pub async fn tick(&self) {
        self.reconcile_recordings().await;
        if self.store.is_some() {
            self.ingest_recordings().await;
            self.reap_staging().await;
        }
        self.sweep_semantic_packages().await;
        self.drain_semantic_exports().await;
        self.emit_drive_history().await;
        if let Err(e) = self.db.expire_local_capture_leases(50).await {
            warn("local-capture lease expiry failed", e);
        }
        let enabled = self.db.meet_enabled().await.unwrap_or(false);
        if !enabled || !self.livekit.configured() {
            return;
        }
        if let Err(e) = self.db.expire_lobby_requests().await {
            warn("lobby expiry failed", e);
        }
        let live: HashSet<String> = match self.livekit.list_rooms().await {
            Ok(rooms) => rooms.into_iter().collect(),
            Err(()) => return warn("ListRooms failed", "twirp"),
        };
        self.retry_delete(
            &live,
            "ended-room",
            self.db.list_ended_meeting_rooms().await,
        )
        .await;
        self.retry_delete(
            &live,
            "breakout child-room",
            self.db.list_closed_breakout_rooms().await,
        )
        .await;
        self.reconcile_breakout_presence().await;
        self.gc_lost_webhooks(&live).await;
        self.reconcile_captions().await;
    }

    async fn retry_delete(
        &self,
        live: &HashSet<String>,
        what: &str,
        rooms: Result<Vec<String>, String>,
    ) {
        let rows = match rooms {
            Ok(r) => r,
            Err(e) => return warn(&format!("{what} query failed"), e),
        };
        for room in rows {
            if !live.contains(&room) {
                continue;
            }
            if self.livekit.delete_room(&room).await.is_err() {
                warn(&format!("{what} DeleteRoom retry failed"), &room);
            }
        }
    }

    // ---- recordings -----------------------------------------------------

    async fn reconcile_recordings(&self) {
        if let Err(e) = self.db.flip_ended_recordings_stopping().await {
            warn("ended-residue flip failed", e);
        }
        if let Err(e) = self.db.fail_unbound_stopping_recordings().await {
            warn("wedge-4 sweep failed", e);
        }
        match self
            .db
            .list_stale_requested_recordings(REQUESTED_GRACE as i32)
            .await
        {
            Err(e) => return warn("stale-requested query failed", e),
            Ok(ids) => {
                for id in ids {
                    if let Err(e) = self
                        .db
                        .bind_egress_failed(
                            id,
                            "egress start never bound (gateway crash before StartRoomComposite)",
                        )
                        .await
                    {
                        warn("stale-requested fail-mark failed", e);
                    }
                }
            }
        }
        if self.livekit.egress() {
            self.reconcile_egress().await;
        }
    }

    async fn reconcile_egress(&self) {
        let live = match self.livekit.list_egress().await {
            Ok(l) => l,
            Err(()) => return warn("ListEgress failed", "twirp"),
        };
        let active: HashSet<&str> = live.iter().filter(|e| e.1).map(|e| e.0.as_str()).collect();
        let rows = match self
            .db
            .list_reconcilable_recordings(REQUESTED_GRACE as i32)
            .await
        {
            Ok(r) => r,
            Err(e) => return warn("reconcile query failed", e),
        };
        let mut known = HashSet::new();
        for row in &rows {
            known.insert(row.egress_id.clone());
            if row.state == "stopping" && active.contains(row.egress_id.as_str()) {
                if self.livekit.stop_egress(&row.egress_id).await.is_err() {
                    warn("retry StopEgress failed", &row.egress_id);
                }
            } else if !active.contains(row.egress_id.as_str()) {
                let Some(key) = row.staging_key.as_deref() else {
                    continue;
                };
                let size = match &self.store {
                    Some(s) => s.stat_size(key).await.ok().flatten(),
                    None => None,
                };
                let info = match size {
                    Some(n) => format!(
                        r#"{{"status":"EGRESS_COMPLETE","fileResults":[{{"size":"{n}"}}]}}"#
                    ),
                    None => r#"{"status":"EGRESS_FAILED","error":"egress vanished from ListEgress; no staging object found"}"#.to_owned(),
                };
                if let Err(e) = self
                    .db
                    .record_egress_ended(&row.room_name, &row.egress_id, &info)
                    .await
                {
                    warn(
                        &format!("synthetic egress_ended failed for recording {}", row.id),
                        e,
                    );
                }
            }
        }
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as i64);
        for (id, is_active, started) in &live {
            if !is_active || known.contains(id) {
                continue;
            }
            if *started != 0 && now_ns - started < REQUESTED_GRACE * 1_000_000_000 {
                continue;
            }
            if self.livekit.stop_egress(id).await.is_err() {
                warn("belt StopEgress failed", id);
            }
        }
    }

    async fn ingest_recordings(&self) {
        let rows = match self.db.list_ingest_candidates().await {
            Ok(r) => r,
            Err(e) => return warn("ingest-candidate query failed", e),
        };
        for row in rows {
            if row.ingest_attempts >= MAX_INGEST_ATTEMPTS {
                if let Err(e) = self.db.mark_recording_ingest_exhausted(row.id).await {
                    warn("ingest exhaustion mark-failed failed", e);
                }
                continue;
            }
            if let Err(e) = self.db.bump_ingest_attempts(row.id).await {
                warn("ingest attempt-count bump failed", e);
                continue;
            }
            if let Err(error) = self
                .ingest_one(
                    row.id,
                    row.meeting_id,
                    row.owner_user_id,
                    &row.staging_key,
                    &row.title,
                    row.started_micros,
                )
                .await
            {
                warn("ingest failed", &error);
                if let Err(e) = self.db.set_recording_error(row.id, &error).await {
                    warn("ingest error-record failed", e);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn ingest_one(
        &self,
        id: i64,
        meeting: i64,
        owner: i64,
        key: &str,
        title: &str,
        started_micros: i64,
    ) -> Result<(), String> {
        let store = self.store.as_ref().ok_or("no object store")?;
        let space = self.db.ensure_meeting_space(meeting).await?;
        let size = store
            .stat_size(key)
            .await?
            .ok_or_else(|| "The specified key does not exist.".to_owned())?;
        let mut whole = Sha256::new();
        let mut manifest: Vec<(String, u64)> = Vec::new();
        let mut total = 0u64;
        let mut at = 0u64;
        while at < size {
            let len = CHUNK.min(size - at);
            let block = store.read_range(key, at, len).await?;
            at += len;
            whole.update(&block);
            let sha = hex(&Sha256::digest(&block));
            let mut random = [0u8; 16];
            getrandom::getrandom(&mut random).map_err(|_| "random unavailable".to_owned())?;
            let temp = format!("tmp/upload/{}", hex(&random));
            store.put_temp(&temp, &block).await?;
            let committed = self
                .db
                .commit_drive_chunk(store, owner, space, &temp, &sha, block.len() as i32)
                .await;
            let _ = store.remove(&temp).await;
            committed?;
            total += block.len() as u64;
            manifest.push((sha, block.len() as u64));
        }
        let manifest_json = if manifest.is_empty() {
            "null".to_owned()
        } else {
            let items: Vec<String> = manifest
                .iter()
                .map(|(s, n)| format!(r#"{{"sha256":"{s}","size":{n}}}"#))
                .collect();
            format!("[{}]", items.join(","))
        };
        let started = jiff::Timestamp::from_microsecond(started_micros)
            .map_err(|_| "bad start time")?
            .to_zoned(jiff::tz::TimeZone::system());
        let name = format!(
            "Recording \u{2014} {title} \u{2014} {} (#{id}).mp4",
            started.strftime("%Y-%m-%d %H:%M")
        );
        let whole_hex = hex(&whole.finalize());
        self.db
            .ingest_drive_version(
                owner,
                space,
                id,
                &name,
                &whole_hex,
                total as i64,
                &manifest_json,
            )
            .await?;
        if store.remove(key).await.is_err() {
            warn("staging delete failed (reaper will retry)", key);
        }
        Ok(())
    }

    async fn reap_staging(&self) {
        let Some(store) = &self.store else { return };
        let objects = match store.list_with_modified("meet-egress/").await {
            Ok(o) => o,
            Err(e) => return warn("staging list failed", e),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        for (key, modified) in objects {
            let state = match self.db.recording_state_by_staging_key(&key).await {
                Ok(s) => s,
                Err(e) => {
                    warn("staging lookup failed", e);
                    continue;
                }
            };
            let old = now - modified > STAGING_KEEP_FAILED;
            let remove = match state.as_deref() {
                None => old,
                Some("ready") => true,
                Some("failed") => old,
                Some(_) => false,
            };
            if remove && store.remove(&key).await.is_err() {
                warn("staging reap failed", &key);
            }
        }
    }

    // ---- semantic recordings -------------------------------------------

    async fn sweep_semantic_packages(&self) {
        let rows = match self.db.list_semantic_delete_pending(BATCH).await {
            Ok(r) => r,
            Err(e) => return warn("semantic delete-pending query failed", e),
        };
        for row in rows {
            self.sweep_one_package(row.id, row.generation).await;
        }
    }

    async fn sweep_one_package(&self, id: i64, generation: i64) {
        let children = match self.db.list_unreleased_semantic_children(id).await {
            Ok(r) => r,
            Err(e) => return warn("semantic children query failed", e),
        };
        for child in children {
            match self.db.release_semantic_child(id, &child, generation).await {
                Err(e) => return warn("child release failed", e),
                Ok(Some(true)) => return,
                Ok(_) => {}
            }
        }
        if let Err(e) = self.db.finalize_semantic_package(id, generation).await {
            warn("package finalize failed", e);
        }
    }

    async fn drain_semantic_exports(&self) {
        let rows = match self.db.list_semantic_export_candidates(BATCH).await {
            Ok(r) => r,
            Err(e) => return warn("semantic export query failed", e),
        };
        for row in rows {
            let claim = match self
                .db
                .claim_semantic_export(row.recording_id, row.generation)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    warn("export claim failed", e);
                    continue;
                }
            };
            let reason = if !claim.claimable {
                if !claim.exhausted {
                    continue;
                }
                "exportCompositionFailed: export composition attempts exhausted"
            } else {
                "exportCompositionFailed: no qualified composition provider (server audio is evidence-pending)"
            };
            if let Err(e) = self
                .db
                .complete_semantic_export(row.recording_id, row.generation, reason)
                .await
            {
                warn("export completion failed", e);
            }
        }
    }

    async fn emit_drive_history(&self) {
        for kind in [
            "recording.stopped",
            "annotation.committed",
            "presentation.pinned",
        ] {
            let rows = match self.db.list_drive_history_candidates(kind, BATCH).await {
                Ok(r) => r,
                Err(e) => {
                    warn("drive-history candidate query failed", e);
                    continue;
                }
            };
            for id in rows {
                if let Err(e) = self.db.emit_drive_history(kind, id).await {
                    warn("drive-history emit refused", e);
                }
            }
        }
    }

    // ---- live legs -------------------------------------------------------

    async fn reconcile_breakout_presence(&self) {
        let children = match self.db.list_open_breakouts().await {
            Ok(r) => r,
            Err(e) => return warn("breakout open-rooms query failed", e),
        };
        let candidates: HashSet<i64> = children.iter().map(|r| r.meeting_id).collect();
        self.sweep_stale_absent(&candidates).await;
        if children.is_empty() {
            return;
        }
        let assignments = match self.db.list_active_breakout_assignments().await {
            Ok(r) => r,
            Err(e) => return warn("breakout assignments query failed", e),
        };
        let mut main_room: HashMap<i64, String> = HashMap::new();
        let mut kids: HashMap<i64, Vec<String>> = HashMap::new();
        let mut room_by_id: HashMap<i64, String> = HashMap::new();
        for r in &children {
            main_room.insert(r.meeting_id, r.main_room_name.clone());
            kids.entry(r.meeting_id)
                .or_default()
                .push(r.room_name.clone());
            room_by_id.insert(r.id, r.room_name.clone());
        }
        let mut presence: HashMap<i64, HashMap<String, Vec<String>>> = HashMap::new();
        let mut meetings: Vec<_> = main_room.iter().collect();
        meetings.sort();
        for (meeting, main) in meetings {
            let mut p: HashMap<String, Vec<String>> = HashMap::new();
            let mut rooms = vec![main.clone()];
            rooms.extend(kids.get(meeting).cloned().unwrap_or_default());
            for room in rooms {
                match self.livekit.list_participants(&room).await {
                    Ok(ids) => {
                        for id in ids {
                            p.entry(id).or_default().push(room.clone());
                        }
                    }
                    Err(()) => warn("breakout ListParticipants failed", &room),
                }
            }
            presence.insert(*meeting, p);
        }
        for a in assignments {
            let assigned = match a.breakout_id {
                None => main_room.get(&a.meeting_id).cloned().unwrap_or_default(),
                Some(b) => match room_by_id.get(&b) {
                    Some(r) => r.clone(),
                    None => continue,
                },
            };
            let key = format!("{}/{}", a.meeting_id, a.identity);
            let rooms = presence
                .get(&a.meeting_id)
                .and_then(|p| p.get(&a.identity))
                .cloned()
                .unwrap_or_default();
            if rooms.is_empty() {
                self.mark_absent_or_stamp(key, a.meeting_id, a.identity)
                    .await;
                continue;
            }
            self.absent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            for room in rooms {
                if room != assigned
                    && self
                        .livekit
                        .remove_participant(&room, &a.identity)
                        .await
                        .is_err()
                {
                    warn("breakout presence-heal RemoveParticipant failed", &room);
                }
            }
        }
    }

    async fn mark_absent_or_stamp(&self, key: String, meeting: i64, identity: String) {
        let seen = self
            .absent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&key);
        if !seen {
            self.absent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, (meeting, identity));
            return;
        }
        match self.db.mark_participant_left(meeting, &identity).await {
            Ok(()) => {
                self.absent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
            }
            Err(e) => warn("breakout absence left_at stamp failed", e),
        }
    }

    async fn sweep_stale_absent(&self, candidates: &HashSet<i64>) {
        let stale: Vec<(String, (i64, String))> = self
            .absent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, (meeting, _))| !candidates.contains(meeting))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, (meeting, identity)) in stale {
            let main = match self.db.meeting_room_name(meeting).await {
                Ok(Some(r)) => r,
                Ok(None) => {
                    self.absent
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&key);
                    continue;
                }
                Err(e) => {
                    warn(
                        "absent-sweep meetings query failed, retaining entry for retry",
                        e,
                    );
                    continue;
                }
            };
            let present = match self.livekit.list_participants(&main).await {
                Ok(p) => p,
                Err(()) => {
                    warn(
                        "absent-sweep ListParticipants failed, retaining entry for retry",
                        &main,
                    );
                    continue;
                }
            };
            if !present.contains(&identity) {
                if let Err(e) = self.db.mark_participant_left(meeting, &identity).await {
                    warn(
                        "absent-sweep left_at stamp failed, retaining entry for retry",
                        e,
                    );
                    continue;
                }
            }
            self.absent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }
    }

    async fn gc_lost_webhooks(&self, live: &HashSet<String>) {
        let rows = match self
            .db
            .list_stale_live_meetings(STALE_WINDOW_SECS as i32)
            .await
        {
            Ok(r) => r,
            Err(e) => return warn("lost-webhook query failed", e),
        };
        for row in rows {
            if live.contains(&row.room_name) {
                continue;
            }
            if let Err(e) = self.db.emit_room_finished(&row.room_name).await {
                warn("room_finished ingest failed", e);
            }
        }
    }

    async fn reconcile_captions(&self) {
        let sessions = if self.livekit.captions_configured() {
            match self.livekit.captions_status().await {
                Ok(s) => s,
                Err(()) => return warn("captions Status failed", "asrbot"),
            }
        } else {
            Vec::new()
        };
        let live: HashSet<&String> = sessions.iter().collect();
        let rows = match self.db.list_meetings_with_captions_on().await {
            Ok(r) => r,
            Err(e) => return warn("captions crashed-session query failed", e),
        };
        let now = now_secs();
        let mut stale = Vec::new();
        for row in &rows {
            if !live.contains(&row.room_name) && row.since.is_none_or(|s| now - s > CAPTIONS_GRACE)
            {
                stale.push(row.id);
            }
        }
        for id in stale {
            if let Err(e) = self.db.clear_captions_flag(id).await {
                warn("captions crashed-session flag-off failed", e);
                continue;
            }
            let bot = format!("cc:{id}");
            if let Err(e) = self.db.notify_captions_off(id, &bot).await {
                warn("captions crashed-session push failed", e);
            }
        }
        if sessions.is_empty() {
            return;
        }
        let orphans = match self.db.list_orphaned_captions_sessions(&sessions).await {
            Ok(r) => r,
            Err(e) => return warn("captions orphaned-session query failed", e),
        };
        for row in orphans {
            if self.livekit.captions_stop(&row.room_name).await.is_err() {
                warn("captions retry-Stop failed", &row.room_name);
            }
            if row.state == "ended"
                && row.since.is_none_or(|s| now_secs() - s > CAPTIONS_GRACE)
                && self.livekit.delete_room(&row.room_name).await.is_err()
            {
                warn(
                    "captions ended-meeting DeleteRoom backstop failed",
                    &row.room_name,
                );
            }
        }
    }
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockStore {
        objects: Mutex<HashMap<String, Vec<u8>>>,
        removed: Mutex<Vec<String>>,
    }

    impl MockStore {
        fn new() -> Self {
            Self {
                objects: Mutex::new(HashMap::new()),
                removed: Mutex::new(Vec::new()),
            }
        }
    }

    impl MeetObjectStore for MockStore {
        fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
            Box::pin(async move {
                Ok(self
                    .objects
                    .lock()
                    .unwrap()
                    .get(key)
                    .map(|b| b.len() as u64))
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
                let end = (start + len as usize).min(data.len());
                Ok(data[start..end].to_vec())
            })
        }
        fn put_temp<'a>(
            &'a self,
            key: &'a str,
            bytes: &'a [u8],
        ) -> BoxFuture<'a, Result<(), String>> {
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
        enabled: AtomicBool,
        lobby_expired: AtomicBool,
        ingested: Mutex<Vec<(i64, i64, String, i64)>>,
        finalized: Mutex<Vec<(i64, i64)>>,
        failed_unbound_called: AtomicBool,
    }

    impl MockDb {
        fn new(enabled: bool) -> Self {
            Self {
                enabled: AtomicBool::new(enabled),
                lobby_expired: AtomicBool::new(false),
                ingested: Mutex::new(Vec::new()),
                finalized: Mutex::new(Vec::new()),
                failed_unbound_called: AtomicBool::new(false),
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
            Box::pin(async { Ok(Vec::new()) })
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
        fn list_stale_requested_recordings(
            &self,
            _: i32,
        ) -> BoxFuture<'_, Result<Vec<i64>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn bind_egress_failed<'a>(
            &'a self,
            _: i64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn list_reconcilable_recordings(
            &self,
            _: i32,
        ) -> BoxFuture<'_, Result<Vec<ReconcileRecording>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn record_egress_ended<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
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
        fn set_recording_error<'a>(
            &'a self,
            _: i64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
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
            Box::pin(async { Ok(Some("ready".into())) })
        }
        fn list_semantic_delete_pending(
            &self,
            _: i64,
        ) -> BoxFuture<'_, Result<Vec<SemanticPending>, String>> {
            Box::pin(async {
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
        fn finalize_semantic_package(
            &self,
            id: i64,
            gen: i64,
        ) -> BoxFuture<'_, Result<(), String>> {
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
        fn emit_drive_history<'a>(
            &'a self,
            _: &'a str,
            _: i64,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn list_open_breakouts(&self) -> BoxFuture<'_, Result<Vec<OpenBreakout>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_active_breakout_assignments(
            &self,
        ) -> BoxFuture<'_, Result<Vec<BreakoutAssignment>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn mark_participant_left<'a>(
            &'a self,
            _: i64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn meeting_room_name(&self, _: i64) -> BoxFuture<'_, Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
        fn list_stale_live_meetings(
            &self,
            _: i32,
        ) -> BoxFuture<'_, Result<Vec<StaleLiveMeeting>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn emit_room_finished<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn list_meetings_with_captions_on(
            &self,
        ) -> BoxFuture<'_, Result<Vec<CaptionsMeeting>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn clear_captions_flag(&self, _: i64) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn notify_captions_off<'a>(
            &'a self,
            _: i64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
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
}
