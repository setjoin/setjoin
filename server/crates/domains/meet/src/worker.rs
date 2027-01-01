//! `meet-reconcile` (#410) runs the Meet sweep on the worker credential.
//! Each tick follows the original worker order:
//!
//! 1. the unconditional drain legs (never gated on a feature flag): recording
//!    reconcile (DB-only legs, then the ListEgress legs when Egress is
//!    enabled), recording ingest and staging reaper (object store), semantic
//!    package sweep, semantic export queue, Drive-History emitter and the
//!    local-capture lease expirer;
//! 2. only when `feature.meet` is ON and LiveKit is configured: lobby expiry,
//!    `ListRooms` (a failure ends the tick), ended-room and closed-breakout
//!    `DeleteRoom` retries, breakout presence healing, the lost-webhook GC and
//!    the captions healer.
//!
//! Stale meetings and crashed caption sessions require conditional reducers.
//! Observe candidates before polling their respective services. The semantic
//! export composer is nil in production Go, so a claimed export always
//! completes failed with Go's fixed reason. The grace map of breakout absences
//! is process-local. The host supplies typed worker and object storage operations.

use crate::livekit::{LiveKit, LiveKitError};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::Mutex,
    time::{Duration, Instant},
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
const RECORDING_BYTES: std::ops::RangeInclusive<u64> = 1..=i64::MAX as u64;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BreakoutAssignment {
    pub meeting_id: i64,
    pub identity: String,
    pub breakout_id: Option<i64>,
    /// Opaque participant tuple version for the two-observation absence check.
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainRoomParticipant {
    pub room_name: String,
    pub version: String,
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
    /// Exact stored JSON string. Only the preliminary grace check uses epoch seconds.
    pub observed_since: Option<String>,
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
/// with the dedicated worker credential at the composition root.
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
        observed: &'a BreakoutAssignment,
    ) -> BoxFuture<'a, Result<bool, String>>;
    fn main_room_participant<'a>(
        &'a self,
        observed: &'a BreakoutAssignment,
    ) -> BoxFuture<'a, Result<Option<MainRoomParticipant>, String>>;
    fn list_stale_live_meetings(
        &self,
        stale_window_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<StaleLiveMeeting>, String>>;
    /// In one reducer, serialize with joins and recheck the meeting ID, room,
    /// live state, absence of active participants or leases and inactivity since the
    /// latest creation, join or departure. Return false without terminal
    /// effects if any check fails. A synthetic webhook cannot provide this.
    fn finish_meeting_if_stale<'a>(
        &'a self,
        observed: &'a StaleLiveMeeting,
        stale_window_secs: i32,
    ) -> BoxFuture<'a, Result<bool, String>>;
    fn list_meetings_with_captions_on(&self)
        -> BoxFuture<'_, Result<Vec<CaptionsMeeting>, String>>;
    /// One reducer must match the meeting, captionsOn and observed captionsSince
    /// (including NULL), then clear and notify in the same transaction. A
    /// mismatch returns false without changing the flag or emitting a push.
    fn clear_captions_if_unchanged<'a>(
        &'a self,
        observed: &'a CaptionsMeeting,
    ) -> BoxFuture<'a, Result<bool, String>>;
    fn list_orphaned_captions_sessions<'a>(
        &'a self,
        rooms: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<OrphanedCaptionsSession>, String>>;
}

pub struct MeetReconcileRunner<DB, S> {
    pub db: DB,
    pub livekit: LiveKit,
    pub store: Option<S>,
    absent: Mutex<HashMap<String, BreakoutAssignment>>,
    untimed_egress: Mutex<HashMap<String, Instant>>,
    empty_staging: Mutex<HashMap<ReconcileRecording, Instant>>,
}

fn warn(what: &str, error: impl std::fmt::Display) {
    eprintln!("meet worker: {what}: {error}");
}

fn recording_filename(title: &str, started: &jiff::Zoned, id: i64) -> String {
    const PREFIX: &str = "Recording \u{2014} ";
    const MAX_NAME_CHARS: usize = 255;
    let suffix = format!(
        " \u{2014} {} (#{id}).mp4",
        started.strftime("%Y-%m-%d %H:%M")
    );
    // Match Drive's character limit while reserving the entire recording suffix.
    let title_limit = MAX_NAME_CHARS - PREFIX.chars().count() - suffix.chars().count();
    let mut name = String::from(PREFIX);
    name.extend(
        title
            .chars()
            .take(title_limit)
            .map(|c| if c == '/' { '-' } else { c }),
    );
    name.push_str(&suffix);
    name
}

#[derive(Default)]
struct BreakoutPresence {
    rooms_by_identity: HashMap<String, Vec<String>>,
    incomplete: bool,
}

impl BreakoutPresence {
    fn observe(&mut self, room: &str, participants: Result<Vec<String>, LiveKitError>) {
        match participants {
            Ok(ids) => {
                for id in ids {
                    self.rooms_by_identity
                        .entry(id)
                        .or_default()
                        .push(room.to_owned());
                }
            }
            Err(_) => {
                self.incomplete = true;
                warn("breakout ListParticipants failed", room);
            }
        }
    }

    // A sighting always counts. Only a complete sweep can confirm an empty room list.
    fn rooms_for(&self, identity: &str) -> Option<&[String]> {
        match self.rooms_by_identity.get(identity) {
            Some(rooms) => Some(rooms),
            None if self.incomplete => None,
            None => Some(&[]),
        }
    }
}

impl<DB: MeetWorkerStore, S: MeetObjectStore> MeetReconcileRunner<DB, S> {
    pub fn new(db: DB, livekit: LiveKit, store: Option<S>) -> Self {
        Self {
            db,
            livekit,
            store,
            absent: Mutex::new(HashMap::new()),
            untimed_egress: Mutex::new(HashMap::new()),
            empty_staging: Mutex::new(HashMap::new()),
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
        // A scheduled room can go live during ListRooms. Its absence from
        // that response says nothing about the newly started meeting.
        let window = STALE_WINDOW_SECS as i32;
        let stale = match self.db.list_stale_live_meetings(window).await {
            Ok(rows) => rows,
            Err(e) => {
                warn("lost-webhook query failed", e);
                Vec::new()
            }
        };
        let live: HashSet<String> = match self.livekit.list_rooms().await {
            Ok(rooms) => rooms.into_iter().collect(),
            Err(_) => return warn("ListRooms failed", "twirp"),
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
        finish_missing_meetings(&stale, &live, window, |row, age| {
            self.db.finish_meeting_if_stale(row, age)
        })
        .await;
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
            Err(e) => warn("stale-requested query failed", e),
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
        // Only consecutive, confirmed empty observations carry grace forward.
        let previous_empty =
            std::mem::take(&mut *self.empty_staging.lock().unwrap_or_else(|e| e.into_inner()));
        let live = match self.livekit.list_egress().await {
            Ok(l) => l,
            Err(_) => return warn("ListEgress failed", "twirp"),
        };
        // Time spent processing other recordings cannot age this snapshot.
        let observed = Instant::now();
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as i64);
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
        let mut empty = HashMap::new();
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
                // A failed lookup says nothing about a recording's existence.
                // Retry next sweep, leaving its state and staging key intact.
                let Some(store) = &self.store else { continue };
                let size = match store.stat_size(key).await {
                    Ok(size) => size,
                    Err(_) => {
                        warn("recording lookup failed", row.id);
                        continue;
                    }
                };
                let info = match size {
                    Some(0) => {
                        let Some(failure) =
                            empty_staging_failure(row, &previous_empty, &mut empty, observed)
                        else {
                            continue;
                        };
                        failure
                    }
                    Some(n) if !RECORDING_BYTES.contains(&n) => {
                        warn("invalid staging recording size", row.id);
                        continue;
                    }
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
        *self.empty_staging.lock().unwrap_or_else(|e| e.into_inner()) = empty;
        let orphans = overdue_egress(
            &live,
            &known,
            &mut self
                .untimed_egress
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            observed,
            now_ns,
        );
        for id in orphans {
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
        let size = store
            .stat_size(key)
            .await?
            .ok_or_else(|| "The specified key does not exist.".to_owned())?;
        if !RECORDING_BYTES.contains(&size) {
            return Err("invalid staging recording size".into());
        }
        let space = self.db.ensure_meeting_space(meeting).await?;
        let mut whole = Sha256::new();
        let mut manifest: Vec<(String, u64)> = Vec::new();
        let mut total = 0u64;
        let mut at = 0u64;
        while at < size {
            let len = CHUNK.min(size - at);
            let block = store.read_range(key, at, len).await?;
            // Only exact ranges reconstruct the object described by HEAD.
            if block.len() as u64 != len {
                return Err("recording range length mismatch".into());
            }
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
        let items: Vec<String> = manifest
            .iter()
            .map(|(s, n)| format!(r#"{{"sha256":"{s}","size":{n}}}"#))
            .collect();
        let manifest_json = format!("[{}]", items.join(","));
        let started = jiff::Timestamp::from_microsecond(started_micros)
            .map_err(|_| "bad start time")?
            .to_zoned(jiff::tz::TimeZone::system());
        let name = recording_filename(title, &started, id);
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
        let mut room_by_id = HashMap::new();
        for r in &children {
            main_room.insert(r.meeting_id, r.main_room_name.clone());
            kids.entry(r.meeting_id)
                .or_default()
                .push(r.room_name.clone());
            room_by_id.insert((r.meeting_id, r.id), r.room_name.clone());
        }
        let mut presence = HashMap::new();
        let mut meetings: Vec<_> = main_room.iter().collect();
        meetings.sort();
        for (meeting, main) in meetings {
            let mut p = BreakoutPresence::default();
            let mut rooms = vec![main.clone()];
            rooms.extend(kids.get(meeting).cloned().unwrap_or_default());
            for room in rooms {
                p.observe(&room, self.livekit.list_participants(&room).await);
            }
            presence.insert(*meeting, p);
        }
        let mut removals = Vec::new();
        for a in &assignments {
            let assigned = match a.breakout_id {
                None => main_room.get(&a.meeting_id),
                Some(b) => room_by_id.get(&(a.meeting_id, b)),
            };
            let Some(assigned) = assigned else { continue };
            let Some(rooms) = presence
                .get(&a.meeting_id)
                .and_then(|p| p.rooms_for(&a.identity))
            else {
                continue;
            };
            let key = format!("{}/{}", a.meeting_id, a.identity);
            if rooms.is_empty() {
                self.mark_absent_or_stamp(key, a.clone()).await;
                continue;
            }
            self.absent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            for room in rooms {
                if room != assigned {
                    removals.push((room, a));
                }
            }
        }
        if removals.is_empty() {
            return;
        }
        // A move or rejoin during ListParticipants can make a stale room the
        // current destination. Only evict against an unchanged participant row.
        let current: HashSet<_> = match self.db.list_active_breakout_assignments().await {
            Ok(rows) => rows.into_iter().collect(),
            Err(e) => return warn("breakout assignment recheck failed", e),
        };
        for (room, a) in removals {
            if current.contains(a)
                && self
                    .livekit
                    .remove_participant(room, &a.identity)
                    .await
                    .is_err()
            {
                warn("breakout presence-heal RemoveParticipant failed", room);
            }
        }
    }

    async fn mark_absent_or_stamp(&self, key: String, observed: BreakoutAssignment) {
        {
            let mut absent = self.absent.lock().unwrap_or_else(|e| e.into_inner());
            if absent.get(&key) != Some(&observed) {
                absent.insert(key, observed);
                return;
            }
        }
        match self.db.mark_participant_left(&observed).await {
            Ok(_) => {
                self.absent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
            }
            Err(e) => warn("breakout absence left_at stamp failed", e),
        }
    }

    async fn sweep_stale_absent(&self, candidates: &HashSet<i64>) {
        let stale: Vec<_> = self
            .absent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, a)| !candidates.contains(&a.meeting_id))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, mut observed) in stale {
            let main = match self.db.main_room_participant(&observed).await {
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
            let present = match self.livekit.list_participants(&main.room_name).await {
                Ok(p) => p,
                Err(_) => {
                    warn(
                        "absent-sweep ListParticipants failed, retaining entry for retry",
                        &main.room_name,
                    );
                    continue;
                }
            };
            if !present.contains(&observed.identity) {
                // Closing a breakout also rewrites its assignments. Start
                // the two-observation check again on the new main-room row.
                if main.version != observed.version {
                    observed.version = main.version;
                    observed.breakout_id = None;
                    self.absent
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key, observed);
                    continue;
                }
                if let Err(e) = self.db.mark_participant_left(&observed).await {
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

    async fn reconcile_captions(&self) {
        if !self.livekit.captions_configured() {
            return;
        }
        // Observe the generation before polling ASR. A restart during or after
        // that poll must never be mistaken for the session we saw missing.
        let rows = match self.db.list_meetings_with_captions_on().await {
            Ok(r) => r,
            Err(e) => return warn("captions crashed-session query failed", e),
        };
        let now = now_secs();
        let sessions = match self.livekit.captions_status().await {
            Ok(s) => s,
            Err(_) => return warn("captions Status failed", "asrbot"),
        };
        clear_missing_captions(&rows, &sessions, now, |row| {
            self.db.clear_captions_if_unchanged(row)
        })
        .await;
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

fn empty_staging_failure(
    row: &ReconcileRecording,
    previous: &HashMap<ReconcileRecording, Instant>,
    empty: &mut HashMap<ReconcileRecording, Instant>,
    observed: Instant,
) -> Option<String> {
    // Start at the first empty HEAD, but require a fresh ListEgress after grace.
    let first = previous.get(row).copied();
    empty.insert(row.clone(), first.unwrap_or_else(Instant::now));
    if observed.duration_since(first?) < Duration::from_secs(REQUESTED_GRACE as u64) {
        return None;
    }
    Some(
        r#"{"status":"EGRESS_FAILED","error":"staging object remained empty after egress ended"}"#
            .to_owned(),
    )
}

fn overdue_egress<'a>(
    live: &'a [(String, bool, i64)],
    known: &HashSet<String>,
    untimed: &mut HashMap<String, Instant>,
    now: Instant,
    now_ns: i64,
) -> Vec<&'a str> {
    // ListEgress falls back to updatedAt when startedAt is absent. Updates
    // must not extend the binding grace beyond first sight of an unbound job.
    let mut pending = HashMap::new();
    let mut overdue = Vec::new();
    for (id, active, started) in live {
        if !active || known.contains(id) {
            continue;
        }
        let first = untimed.get(id).copied().unwrap_or(now);
        pending.insert(id.clone(), first);
        if (*started > 0 && now_ns - started >= REQUESTED_GRACE * 1_000_000_000)
            || now.duration_since(first) >= Duration::from_secs(REQUESTED_GRACE as u64)
        {
            overdue.push(id.as_str());
        }
    }
    *untimed = pending;
    overdue
}

async fn finish_missing_meetings<'a>(
    rows: &'a [StaleLiveMeeting],
    live: &HashSet<String>,
    window: i32,
    mut finish: impl FnMut(&'a StaleLiveMeeting, i32) -> BoxFuture<'a, Result<bool, String>>,
) {
    for row in rows {
        if live.contains(&row.room_name) {
            continue;
        }
        if let Err(e) = finish(row, window).await {
            warn("conditional stale meeting cleanup failed", e);
        }
    }
}

async fn clear_missing_captions<'a>(
    rows: &'a [CaptionsMeeting],
    sessions: &[String],
    now: f64,
    mut clear: impl FnMut(&'a CaptionsMeeting) -> BoxFuture<'a, Result<bool, String>>,
) {
    let live: HashSet<_> = sessions.iter().collect();
    for row in rows {
        let overdue = match (&row.observed_since, row.since) {
            (None, None) => true,
            (Some(_), Some(s)) => s.is_finite() && now - s > CAPTIONS_GRACE,
            _ => false,
        };
        if !overdue || live.contains(&row.room_name) {
            continue;
        }
        if let Err(e) = clear(row).await {
            warn("conditional caption cleanup failed", e);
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

    #[test]
    fn persistent_empty_staging_fails_only_after_grace_for_the_same_recording() {
        let row = ReconcileRecording {
            id: 42,
            state: "stopping".into(),
            egress_id: "EG_recording".into(),
            staging_key: Some("meet-egress/42-room.mp4".into()),
            room_name: "room".into(),
        };
        let mut empty = HashMap::new();
        let previous = HashMap::new();
        assert!(empty_staging_failure(&row, &previous, &mut empty, Instant::now()).is_none());
        let deadline = empty[&row] + Duration::from_secs(120);
        let previous = std::mem::take(&mut empty);
        let before = deadline - Duration::from_nanos(1);
        assert!(empty_staging_failure(&row, &previous, &mut empty, before).is_none());

        let previous = std::mem::take(&mut empty);
        let mut rebound = row.clone();
        rebound.egress_id = "EG_replacement".into();
        assert!(empty_staging_failure(&rebound, &previous, &mut empty, deadline).is_none());
        let failure = empty_staging_failure(&row, &previous, &mut empty, deadline).unwrap();
        let event: serde_json::Value = serde_json::from_str(&failure).unwrap();
        assert_eq!(event["status"], "EGRESS_FAILED");
        assert!(event.get("fileResults").is_none());
    }

    #[test]
    fn refreshing_egress_timestamps_cannot_extend_binding_grace() {
        let first = Instant::now();
        let grace = Duration::from_secs(REQUESTED_GRACE as u64);
        let mut pending = HashMap::new();
        let mut known = HashSet::new();
        for elapsed in [Duration::ZERO, grace - Duration::from_nanos(1), grace] {
            let now_ns = 1 + elapsed.as_nanos() as i64;
            let live = [
                ("orphan".to_owned(), true, now_ns),
                ("binding".to_owned(), true, now_ns),
            ];
            if elapsed == grace {
                known.insert("binding".to_owned());
            }
            let due = overdue_egress(&live, &known, &mut pending, first + elapsed, now_ns);
            if elapsed < grace {
                assert!(due.is_empty());
            } else {
                assert_eq!(due, ["orphan"]);
            }
        }
    }

    #[test]
    fn untimed_egress_gets_binding_grace_and_only_persistent_orphans_are_stopped() {
        let first = Instant::now();
        let deadline = first + Duration::from_secs(REQUESTED_GRACE as u64);
        let mut untimed = HashMap::new();
        let live = [
            ("binding".to_owned(), true, 0),
            ("orphan".to_owned(), true, 0),
            ("old".to_owned(), true, 1),
            ("finished".to_owned(), false, 0),
        ];
        let now_ns = REQUESTED_GRACE * 1_000_000_000 + 1;
        let mut known = HashSet::new();
        assert_eq!(
            overdue_egress(&live, &known, &mut untimed, first, now_ns),
            ["old"]
        );
        known.insert("binding".into());
        let before = deadline - Duration::from_nanos(1);
        assert_eq!(
            overdue_egress(&live, &known, &mut untimed, before, now_ns),
            ["old"]
        );
        assert_eq!(
            overdue_egress(&live, &known, &mut untimed, deadline, now_ns),
            ["orphan", "old"]
        );
        assert_eq!(
            untimed,
            HashMap::from([("orphan".into(), first), ("old".into(), first)])
        );
        assert!(overdue_egress(&[], &known, &mut untimed, deadline, now_ns).is_empty());
        assert!(untimed.is_empty());
    }

    #[tokio::test]
    async fn missing_meetings_keep_the_room_and_window_for_the_final_recheck() {
        let meeting = |id, room: &str| StaleLiveMeeting {
            id,
            room_name: room.into(),
        };
        let rows = [
            meeting(1, "live"),
            meeting(2, "rejoined"),
            meeting(3, "unavailable"),
            meeting(4, "idle"),
        ];
        let live = HashSet::from(["live".to_owned()]);
        let mut calls = Vec::new();
        finish_missing_meetings(&rows, &live, 600, |row, window| {
            calls.push((row.id, row.room_name.as_str(), window));
            Box::pin(async move {
                match row.id {
                    2 => Ok(false), // Rejoined since selection.
                    3 => Err("retry".into()),
                    _ => Ok(true),
                }
            })
        })
        .await;
        assert_eq!(
            calls,
            [
                (2, "rejoined", 600),
                (3, "unavailable", 600),
                (4, "idle", 600)
            ]
        );
    }

    #[tokio::test]
    async fn caption_cleanup_preserves_the_observed_generation_even_on_a_restart() {
        let caption = |id, room: &str, since: Option<f64>| CaptionsMeeting {
            id,
            room_name: room.into(),
            observed_since: since.map(|s| s.to_string()),
            since,
        };
        let rows = [
            caption(1, "live", Some(1.0)),
            caption(2, "starting", Some(40.0)),
            caption(3, "restarted", Some(12.125)),
            caption(4, "legacy", None),
            caption(5, "invalid", Some(f64::NEG_INFINITY)),
        ];
        let mut calls = Vec::new();
        clear_missing_captions(&rows, &["live".into()], 100.0, |row| {
            calls.push((row.id, row.since));
            // The restarted session has a different generation at write time.
            let current = if row.id == 3 { Some(99.0) } else { None };
            Box::pin(async move { Ok(row.since == current) })
        })
        .await;
        assert_eq!(calls, [(3, Some(12.125)), (4, None)]);
    }

    #[test]
    fn recording_filename_replaces_slashes_and_preserves_valid_titles() {
        let started = jiff::Timestamp::UNIX_EPOCH.to_zoned(jiff::tz::TimeZone::UTC);
        assert_eq!(
            recording_filename("Sales / Engineering", &started, 7),
            "Recording — Sales - Engineering — 1970-01-01 00:00 (#7).mp4"
        );
        assert_eq!(
            recording_filename("Standup", &started, 8),
            "Recording — Standup — 1970-01-01 00:00 (#8).mp4"
        );
    }

    #[test]
    fn recording_filename_truncates_only_the_unicode_title() {
        let started = jiff::Timestamp::UNIX_EPOCH.to_zoned(jiff::tz::TimeZone::UTC);
        let name = recording_filename(&"会".repeat(300), &started, i64::MAX);
        assert_eq!(name.chars().count(), 255);
        assert!(name.starts_with("Recording — 会"));
        assert!(name.ends_with(" — 1970-01-01 00:00 (#9223372036854775807).mp4"));
    }

    #[test]
    fn absence_requires_successful_reads_of_main_and_all_children() {
        for failed in ["main", "child", "sibling"] {
            let mut presence = BreakoutPresence::default();
            for room in ["main", "child", "sibling"] {
                presence.observe(
                    room,
                    if room == failed {
                        Err(LiveKitError)
                    } else {
                        Ok(vec![])
                    },
                );
            }
            assert!(presence.rooms_for("alex").is_none());
        }

        let mut complete = BreakoutPresence::default();
        complete.observe("main", Ok(vec![]));
        complete.observe("child", Ok(vec![]));
        assert!(complete
            .rooms_for("alex")
            .is_some_and(|rooms| rooms.is_empty()));
    }

    #[test]
    fn partial_sweep_still_reports_confirmed_presence() {
        let mut presence = BreakoutPresence::default();
        presence.observe("main", Err(LiveKitError));
        presence.observe("child", Ok(vec!["alex".into()]));
        assert_eq!(
            presence.rooms_for("alex"),
            Some(["child".to_owned()].as_slice())
        );
        assert!(presence.rooms_for("blair").is_none());
    }
}
