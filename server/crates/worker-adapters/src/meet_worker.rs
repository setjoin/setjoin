//! Thin gateway adapter for `meet-reconcile` (#410).
//!
//! All reconcile orchestration lives in `setjoin_meet::worker`; this module
//! implements [`MeetWorkerStore`] and [`MeetObjectStore`] over `WorkerPool`
//! and `S3Store`.
use crate::{blob_store::S3Store, meet_livekit::LiveKit};
use setjoin_meet::worker::{
    BoxFuture, BreakoutAssignment, CaptionsMeeting, IngestCandidate, MainRoomParticipant,
    MeetObjectStore, MeetReconcileRunner, MeetWorkerStore, OpenBreakout, OrphanedCaptionsSession,
    ReconcileRecording, SemanticExportCandidate, SemanticExportClaim, SemanticPending,
    StaleLiveMeeting,
};
use setjoin_pg::{Param, Row, Type, WorkerPool};
use std::future::Future;

pub use setjoin_meet::worker::{INTERVAL, NAME};

pub struct MeetReconcile {
    runner: MeetReconcileRunner<GatewayMeetWorkerStore, GatewayMeetObjectStore>,
}

struct GatewayMeetObjectStore(S3Store);

impl MeetObjectStore for GatewayMeetObjectStore {
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(self.0.stat_size(key))
    }
    fn read_range<'a>(
        &'a self,
        key: &'a str,
        offset: u64,
        len: u64,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(self.0.read_range(key, offset, len))
    }
    fn put_temp<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(self.0.put_temp(key, bytes))
    }
    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            use crate::blob_store::ObjectStore as _;
            self.0.remove(key).await
        })
    }
    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        canonical_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(self.0.promote(temp_key, canonical_key))
    }
    fn list_with_modified<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, i64)>, String>> {
        Box::pin(self.0.list_with_modified(prefix))
    }
}

struct GatewayMeetWorkerStore(WorkerPool);

fn format_pg_error(err: setjoin_pg::StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code) => format!("ERROR: {} (SQLSTATE {code})", err.message),
        None => err.message,
    }
}

impl GatewayMeetWorkerStore {
    async fn transition(&self, sql: &str, params: &[Param<'_>]) -> Result<bool, String> {
        let mut tx = self.0.begin_read_write().await.map_err(format_pg_error)?;
        let result = tx
            .query(sql, params)
            .await
            .map_err(format_pg_error)
            .and_then(|rows| match rows.as_slice() {
                [row] => row.try_get::<_, bool>(0).map_err(|e| e.to_string()),
                _ => Err("expected one meeting transition result".into()),
            });
        match result {
            Ok(changed) => {
                tx.commit().await.map_err(format_pg_error)?;
                Ok(changed)
            }
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }

    async fn query_ro(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, String> {
        let mut tx = self
            .0
            .begin_repeatable_read_only()
            .await
            .map_err(format_pg_error)?;
        let rows = match tx.query(sql, params).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format_pg_error(e));
            }
        };
        tx.commit().await.map_err(format_pg_error)?;
        Ok(rows)
    }

    async fn query_rw(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, String> {
        let mut tx = self.0.begin_read_write().await.map_err(format_pg_error)?;
        let rows = match tx.query(sql, params).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format_pg_error(e));
            }
        };
        tx.commit().await.map_err(format_pg_error)?;
        Ok(rows)
    }
}

impl MeetWorkerStore for GatewayMeetWorkerStore {
    fn meet_enabled(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.meet'),false)",
                    &[],
                )
                .await?;
            Ok(rows.first().is_some_and(|r| r.get::<_, bool>(0)))
        })
    }

    fn expire_local_capture_leases(&self, batch: i32) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "SELECT meeting_local_capture_lease_expire($1)",
                &[(&batch, Type::INT4)],
            )
            .await
            .map(|_| ())
        })
    }

    fn expire_lobby_requests(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw("SELECT meeting_requests_expire()", &[])
                .await
                .map(|_| ())
        })
    }

    fn list_ended_meeting_rooms(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT room_name::text FROM meetings WHERE state = 'ended' AND ended_at > now() - interval '24 hours'",
                    &[],
                )
                .await?;
            Ok(rows.into_iter().map(|r| r.get(0)).collect())
        })
    }

    fn list_closed_breakout_rooms(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT b.room_name::text FROM meeting_breakouts b JOIN meetings m ON m.id = b.meeting_id \
                     WHERE (b.state = 'closed' AND b.closed_at > now() - interval '24 hours') \
                        OR (m.state = 'ended' AND m.ended_at > now() - interval '24 hours')",
                    &[],
                )
                .await?;
            Ok(rows.into_iter().map(|r| r.get(0)).collect())
        })
    }

    fn flip_ended_recordings_stopping(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "UPDATE meeting_recordings r SET state = 'stopping' FROM meetings m \
                 WHERE m.id = r.meeting_id AND m.state = 'ended' \
                   AND (r.state = 'active' OR (r.state = 'requested' AND r.egress_id IS NOT NULL))",
                &[],
            )
            .await
            .map(|_| ())
        })
    }

    fn fail_unbound_stopping_recordings(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "UPDATE meeting_recordings SET state = 'failed', stopped_at = COALESCE(stopped_at, now()), \
                        error = COALESCE(error, 'stopping with no egress binding (wedge-4 sweep)') \
                 WHERE state = 'stopping' AND egress_id IS NULL",
                &[],
            )
            .await
            .map(|_| ())
        })
    }

    fn list_stale_requested_recordings(
        &self,
        grace_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<i64>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT id FROM meeting_recordings WHERE state = 'requested' AND egress_id IS NULL \
                     AND started_at < now() - make_interval(secs => $1::int)",
                    &[(&grace_secs, Type::INT4)],
                )
                .await?;
            Ok(rows.into_iter().map(|r| r.get(0)).collect())
        })
    }

    fn bind_egress_failed<'a>(
        &'a self,
        recording_id: i64,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "SELECT meeting_recording_bind_egress($1, NULL, NULL, false, $2)",
                &[(&recording_id, Type::INT8), (&reason, Type::TEXT)],
            )
            .await
            .map(|_| ())
        })
    }

    fn list_reconcilable_recordings(
        &self,
        grace_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<ReconcileRecording>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT r.id, r.state, r.egress_id, r.staging_key, m.room_name::text \
                     FROM meeting_recordings r JOIN meetings m ON m.id = r.meeting_id \
                     WHERE r.state IN ('active', 'stopping') AND r.egress_id IS NOT NULL \
                       AND r.started_at < now() - make_interval(secs => $1::int)",
                    &[(&grace_secs, Type::INT4)],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| ReconcileRecording {
                    id: r.get(0),
                    state: r.get(1),
                    egress_id: r.get(2),
                    staging_key: r.get(3),
                    room_name: r.get(4),
                })
                .collect())
        })
    }

    fn record_egress_ended<'a>(
        &'a self,
        room: &'a str,
        egress_id: &'a str,
        info_json: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "SELECT meeting_recording_event($1::text::uuid, $2, 'egress_ended', $3::jsonb)",
                &[
                    (&room, Type::TEXT),
                    (&egress_id, Type::TEXT),
                    (&info_json, Type::TEXT),
                ],
            )
            .await
            .map(|_| ())
        })
    }

    fn list_ingest_candidates(&self) -> BoxFuture<'_, Result<Vec<IngestCandidate>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT r.id, r.meeting_id, m.owner_user_id, r.staging_key, r.ingest_attempts, m.title, \
                            (extract(epoch FROM r.started_at) * 1000000)::int8 \
                     FROM meeting_recordings r JOIN meetings m ON m.id = r.meeting_id \
                     WHERE r.state = 'pending_ingest' AND r.staging_key IS NOT NULL",
                    &[],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| IngestCandidate {
                    id: r.get(0),
                    meeting_id: r.get(1),
                    owner_user_id: r.get(2),
                    staging_key: r.get(3),
                    ingest_attempts: r.get(4),
                    title: r.get(5),
                    started_micros: r.get(6),
                })
                .collect())
        })
    }

    fn mark_recording_ingest_exhausted(&self, id: i64) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "UPDATE meeting_recordings SET state='failed', \
                 error = 'ingest failed after '||ingest_attempts||' attempts: '||COALESCE(error,'') \
                 WHERE id = $1 AND state = 'pending_ingest'",
                &[(&id, Type::INT8)],
            )
            .await
            .map(|_| ())
        })
    }

    fn bump_ingest_attempts(&self, id: i64) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "UPDATE meeting_recordings SET ingest_attempts = ingest_attempts + 1 WHERE id = $1",
                &[(&id, Type::INT8)],
            )
            .await
            .map(|_| ())
        })
    }

    fn set_recording_error<'a>(
        &'a self,
        id: i64,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "UPDATE meeting_recordings SET error = $2 WHERE id = $1",
                &[(&id, Type::INT8), (&error, Type::TEXT)],
            )
            .await
            .map(|_| ())
        })
    }

    fn ensure_meeting_space(&self, meeting_id: i64) -> BoxFuture<'_, Result<i64, String>> {
        Box::pin(async move {
            let rows = self
                .query_rw(
                    "SELECT meeting_space_ensure($1)",
                    &[(&meeting_id, Type::INT8)],
                )
                .await?;
            rows.first()
                .map(|r| r.get(0))
                .ok_or_else(|| "no space".to_owned())
        })
    }

    fn commit_drive_chunk<'a>(
        &'a self,
        store: &'a dyn MeetObjectStore,
        owner: i64,
        space: i64,
        temp_key: &'a str,
        sha256: &'a str,
        size: i32,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_read_write_bounded_with(
                    std::time::Duration::from_secs(15),
                    Some(std::time::Duration::from_secs(8)),
                    Some(std::time::Duration::from_secs(3)),
                )
                .await
                .map_err(format_pg_error)?;
            let outcome = async {
                let scope: String = tx
                    .query(
                        "SELECT drive_chunk_upload_require($1, $2)",
                        &[(&owner, Type::INT8), (&space, Type::INT8)],
                    )
                    .await
                    .map_err(format_pg_error)?
                    .first()
                    .ok_or("no scope")?
                    .get(0);
                tx.query(
                    "SELECT pg_advisory_xact_lock(hashtextextended('drive-chunk:' || $1::text || ':' || $2::text, 0))",
                    &[(&scope, Type::TEXT), (&sha256.to_owned(), Type::TEXT)],
                )
                .await
                .map_err(format_pg_error)?;
                store.promote(temp_key, &format!("drive/{scope}/{sha256}")).await?;
                tx.query(
                    "SELECT drive_chunk_register($1, $2, $3, $4)",
                    &[
                        (&owner, Type::INT8),
                        (&space, Type::INT8),
                        (&sha256.to_owned(), Type::TEXT),
                        (&size, Type::INT4),
                    ],
                )
                .await
                .map_err(format_pg_error)?;
                Ok::<(), String>(())
            }
            .await;
            match outcome {
                Ok(()) => tx.commit().await.map_err(format_pg_error),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        })
    }

    fn ingest_drive_version<'a>(
        &'a self,
        owner: i64,
        space: i64,
        recording_id: i64,
        name: &'a str,
        whole_sha256: &'a str,
        total_bytes: i64,
        manifest_json: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(format_pg_error)?;
            let outcome = async {
                let node: i64 = tx
                    .query(
                        "SELECT drive_node_create($1, $2, NULL, 'file', $3, 'video/mp4')",
                        &[(&owner, Type::INT8), (&space, Type::INT8), (&name, Type::TEXT)],
                    )
                    .await
                    .map_err(format_pg_error)?
                    .first()
                    .ok_or("no node")?
                    .get(0);
                let put: String = tx
                    .query(
                        "SELECT drive_file_put_version($1, $2, $3, $4, 'video/mp4', NULL, $5::jsonb, \
                         'meeting recording ingest', 'meet-egress')::text",
                        &[
                            (&owner, Type::INT8),
                            (&node, Type::INT8),
                            (&whole_sha256, Type::TEXT),
                            (&total_bytes, Type::INT8),
                            (&manifest_json, Type::TEXT),
                        ],
                    )
                    .await
                    .map_err(format_pg_error)?
                    .first()
                    .ok_or("no version")?
                    .get(0);
                let version = serde_json::from_str::<serde_json::Value>(&put)
                    .map_err(|e| e.to_string())?["versionId"]
                    .as_i64()
                    .unwrap_or(0);
                tx.query(
                    "SELECT meeting_recording_ingested($1, $2, $3)",
                    &[
                        (&recording_id, Type::INT8),
                        (&node, Type::INT8),
                        (&version, Type::INT8),
                    ],
                )
                .await
                .map_err(format_pg_error)?;
                Ok::<(), String>(())
            }
            .await;
            match outcome {
                Ok(()) => tx.commit().await.map_err(format_pg_error),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        })
    }

    fn recording_state_by_staging_key<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT state FROM meeting_recordings WHERE staging_key = $1",
                    &[(&key, Type::TEXT)],
                )
                .await?;
            Ok(rows.first().map(|r| r.get(0)))
        })
    }

    fn list_semantic_delete_pending(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<SemanticPending>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT id, deletion_generation FROM meeting_semantic_recordings \
                     WHERE package_state = 'DELETE_PENDING' ORDER BY id LIMIT $1",
                    &[(&limit, Type::INT8)],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| SemanticPending {
                    id: r.get(0),
                    generation: r.get(1),
                })
                .collect())
        })
    }

    fn list_unreleased_semantic_children(
        &self,
        recording_id: i64,
    ) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT child FROM meeting_semantic_children WHERE recording_id = $1 AND NOT released ORDER BY child",
                    &[(&recording_id, Type::INT8)],
                )
                .await?;
            Ok(rows.into_iter().map(|r| r.get(0)).collect())
        })
    }

    fn release_semantic_child<'a>(
        &'a self,
        recording_id: i64,
        child: &'a str,
        generation: i64,
    ) -> BoxFuture<'a, Result<Option<bool>, String>> {
        Box::pin(async move {
            let rows = self
                .query_rw(
                    "WITH receipt AS (SELECT meeting_semantic_child_release($1, $2, $3) AS r) \
                     SELECT (receipt.r->>'heldBeforeRelease')::boolean, (receipt.r->>'alreadyReleased')::boolean FROM receipt",
                    &[(&recording_id, Type::INT8), (&child, Type::TEXT), (&generation, Type::INT8)],
                )
                .await?;
            Ok(rows.first().and_then(|r| r.get(0)))
        })
    }

    fn finalize_semantic_package(
        &self,
        recording_id: i64,
        generation: i64,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "SELECT meeting_semantic_package_finalize($1, $2)",
                &[(&recording_id, Type::INT8), (&generation, Type::INT8)],
            )
            .await
            .map(|_| ())
        })
    }

    fn list_semantic_export_candidates(
        &self,
        limit: i64,
    ) -> BoxFuture<'_, Result<Vec<SemanticExportCandidate>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT e.recording_id, e.generation FROM meeting_semantic_exports e \
                     WHERE e.state IN ('pending', 'composing') \
                       AND (e.state = 'pending' OR e.claimed_at IS NULL OR e.claimed_at < now() - interval '10 minutes') \
                     ORDER BY e.recording_id, e.generation LIMIT $1",
                    &[(&limit, Type::INT8)],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| SemanticExportCandidate {
                    recording_id: r.get(0),
                    generation: r.get(1),
                })
                .collect())
        })
    }

    fn claim_semantic_export(
        &self,
        recording_id: i64,
        generation: i64,
    ) -> BoxFuture<'_, Result<SemanticExportClaim, String>> {
        Box::pin(async move {
            let rows = self
                .query_rw(
                    "WITH claim AS (SELECT meeting_semantic_export_claim($1, $2) AS r) \
                     SELECT (claim.r->>'claimable')::boolean, COALESCE((claim.r->>'exhausted')::boolean, false) FROM claim",
                    &[(&recording_id, Type::INT8), (&generation, Type::INT8)],
                )
                .await?;
            Ok(SemanticExportClaim {
                claimable: rows.first().and_then(|r| r.get(0)).unwrap_or(false),
                exhausted: rows.first().map(|r| r.get(1)).unwrap_or(false),
            })
        })
    }

    fn complete_semantic_export<'a>(
        &'a self,
        recording_id: i64,
        generation: i64,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let zero = 0i64;
            self.query_rw(
                "SELECT meeting_semantic_export_complete($1, $2, $3, $4, $5, NULLIF($6, ''))",
                &[
                    (&recording_id, Type::INT8),
                    (&generation, Type::INT8),
                    (&false, Type::BOOL),
                    (&zero, Type::INT8),
                    (&zero, Type::INT8),
                    (&reason.to_owned(), Type::TEXT),
                ],
            )
            .await
            .map(|_| ())
        })
    }

    fn list_drive_history_candidates<'a>(
        &'a self,
        kind: &'a str,
        limit: i64,
    ) -> BoxFuture<'a, Result<Vec<i64>, String>> {
        Box::pin(async move {
            let sql = match kind {
                "recording.stopped" => {
                    "SELECT r.id FROM meeting_semantic_recordings r WHERE r.rec_state = 'stopped' \
                     AND NOT EXISTS (SELECT 1 FROM drive_meet_history_events h WHERE h.source_kind = 'recording.stopped' AND h.source_id = r.id) \
                     ORDER BY r.id LIMIT $1"
                }
                "annotation.committed" => {
                    "SELECT a.id FROM meeting_presentation_annotations a \
                     WHERE NOT EXISTS (SELECT 1 FROM drive_meet_history_events h WHERE h.source_kind = 'annotation.committed' AND h.source_id = a.id) \
                     ORDER BY a.id LIMIT $1"
                }
                "presentation.pinned" => {
                    "SELECT p.id FROM meeting_presentations p \
                     WHERE NOT EXISTS (SELECT 1 FROM drive_meet_history_events h WHERE h.source_kind = 'presentation.pinned' AND h.source_id = p.id) \
                     ORDER BY p.id LIMIT $1"
                }
                other => return Err(format!("unknown history kind: {other}")),
            };
            let rows = self.query_ro(sql, &[(&limit, Type::INT8)]).await?;
            Ok(rows.into_iter().map(|r| r.get(0)).collect())
        })
    }

    fn emit_drive_history<'a>(
        &'a self,
        kind: &'a str,
        source_id: i64,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.query_rw(
                "SELECT drive_meet_history_emit($1, $2)",
                &[(&kind.to_owned(), Type::TEXT), (&source_id, Type::INT8)],
            )
            .await
            .map(|_| ())
        })
    }

    fn list_open_breakouts(&self) -> BoxFuture<'_, Result<Vec<OpenBreakout>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT b.id, b.meeting_id, b.room_name::text, m.room_name::text FROM meeting_breakouts b \
                     JOIN meetings m ON m.id = b.meeting_id WHERE b.state = 'open' AND m.state = 'live'",
                    &[],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| OpenBreakout {
                    id: r.get(0),
                    meeting_id: r.get(1),
                    room_name: r.get(2),
                    main_room_name: r.get(3),
                })
                .collect())
        })
    }

    fn list_active_breakout_assignments(
        &self,
    ) -> BoxFuture<'_, Result<Vec<BreakoutAssignment>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT meeting_id, identity, breakout_id, xmin::text FROM meeting_participants \
                     WHERE role = 'member' AND left_at IS NULL AND banned_at IS NULL \
                       AND meeting_id IN (SELECT DISTINCT meeting_id FROM meeting_breakouts WHERE state = 'open')",
                    &[],
                )
                .await?;
            rows.into_iter()
                .map(|r| {
                    Ok(BreakoutAssignment {
                        meeting_id: r.try_get(0).map_err(|e| e.to_string())?,
                        identity: r.try_get(1).map_err(|e| e.to_string())?,
                        breakout_id: r.try_get(2).map_err(|e| e.to_string())?,
                        version: r.try_get(3).map_err(|e| e.to_string())?,
                    })
                })
                .collect()
        })
    }

    fn mark_participant_left<'a>(
        &'a self,
        observed: &'a BreakoutAssignment,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            self.transition(
                "SELECT public.meeting_mark_participant_left_if_unchanged($1, $2, $3)",
                &[
                    (&observed.meeting_id, Type::INT8),
                    (&observed.identity, Type::TEXT),
                    (&observed.version, Type::TEXT),
                ],
            )
            .await
        })
    }

    fn main_room_participant<'a>(
        &'a self,
        observed: &'a BreakoutAssignment,
    ) -> BoxFuture<'a, Result<Option<MainRoomParticipant>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT m.room_name::text, p.xmin::text FROM meetings m \
                     JOIN meeting_participants p ON p.meeting_id = m.id \
                     WHERE m.id = $1 AND p.identity = $2 AND m.state = 'live' \
                       AND p.role = 'member' AND p.left_at IS NULL AND p.banned_at IS NULL \
                       AND p.breakout_id IS NULL AND NOT EXISTS (SELECT FROM meeting_breakouts b \
                         WHERE b.meeting_id = m.id AND b.state = 'open')",
                    &[
                        (&observed.meeting_id, Type::INT8),
                        (&observed.identity, Type::TEXT),
                    ],
                )
                .await?;
            match rows.as_slice() {
                [] => Ok(None),
                [row] => Ok(Some(MainRoomParticipant {
                    room_name: row.try_get(0).map_err(|e| e.to_string())?,
                    version: row.try_get(1).map_err(|e| e.to_string())?,
                })),
                _ => Err("ambiguous main room participant".into()),
            }
        })
    }

    fn list_stale_live_meetings(
        &self,
        stale_window_secs: i32,
    ) -> BoxFuture<'_, Result<Vec<StaleLiveMeeting>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT m.id, m.room_name::text FROM meetings m WHERE m.state = 'live' \
                     AND NOT EXISTS (SELECT 1 FROM meeting_local_capture_leases l WHERE l.meeting_id = m.id \
                         AND l.lease_state = 'live' AND l.expires_at > now()) \
                     AND NOT EXISTS (SELECT 1 FROM meeting_participants p WHERE p.meeting_id = m.id AND p.left_at IS NULL) \
                     AND GREATEST(m.created_at, \
                          COALESCE((SELECT max(joined_at) FROM meeting_participants WHERE meeting_id = m.id), '-infinity'), \
                          COALESCE((SELECT max(left_at) FROM meeting_participants WHERE meeting_id = m.id), '-infinity') \
                        ) < now() - make_interval(secs => $1::int)",
                    &[(&stale_window_secs, Type::INT4)],
                )
                .await?;
            rows.into_iter()
                .map(|r| {
                    Ok(StaleLiveMeeting {
                        id: r.try_get(0).map_err(|e| e.to_string())?,
                        room_name: r.try_get(1).map_err(|e| e.to_string())?,
                    })
                })
                .collect()
        })
    }

    fn finish_meeting_if_stale<'a>(
        &'a self,
        observed: &'a StaleLiveMeeting,
        stale_window_secs: i32,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            self.transition(
                "SELECT public.finish_meeting_if_stale($1, $2::text::uuid, $3)",
                &[
                    (&observed.id, Type::INT8),
                    (&observed.room_name, Type::TEXT),
                    (&stale_window_secs, Type::INT4),
                ],
            )
            .await
        })
    }

    fn list_meetings_with_captions_on(
        &self,
    ) -> BoxFuture<'_, Result<Vec<CaptionsMeeting>, String>> {
        Box::pin(async move {
            let rows = self
                .query_ro(
                    "SELECT id, room_name::text, settings->>'captionsSince', \
                         CASE WHEN pg_input_is_valid(settings->>'captionsSince', 'timestamptz') \
                              THEN extract(epoch FROM (settings->>'captionsSince')::timestamptz)::float8 END \
                     FROM meetings WHERE settings->'captionsOn' = 'true'::jsonb",
                    &[],
                )
                .await?;
            rows.into_iter()
                .map(|r| {
                    Ok(CaptionsMeeting {
                        id: r.try_get(0).map_err(|e| e.to_string())?,
                        room_name: r.try_get(1).map_err(|e| e.to_string())?,
                        observed_since: r.try_get(2).map_err(|e| e.to_string())?,
                        since: r.try_get(3).map_err(|e| e.to_string())?,
                    })
                })
                .collect()
        })
    }

    fn clear_captions_if_unchanged<'a>(
        &'a self,
        observed: &'a CaptionsMeeting,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            self.transition(
                "SELECT public.clear_captions_if_unchanged($1, $2::text::uuid, $3)",
                &[
                    (&observed.id, Type::INT8),
                    (&observed.room_name, Type::TEXT),
                    (&observed.observed_since, Type::TEXT),
                ],
            )
            .await
        })
    }

    fn list_orphaned_captions_sessions<'a>(
        &'a self,
        rooms: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<OrphanedCaptionsSession>, String>> {
        Box::pin(async move {
            let owned: Vec<String> = rooms.to_vec();
            let rows = self
                .query_ro(
                    "SELECT id, room_name::text, state, extract(epoch FROM (settings->>'captionsSince')::timestamptz)::float8 \
                     FROM meetings WHERE room_name::text = ANY($1::text[]) \
                     AND (COALESCE((settings->>'captionsOn')::boolean, false) = false OR state = 'ended')",
                    &[(&owned, Type::TEXT_ARRAY)],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| OrphanedCaptionsSession {
                    room_name: r.get(1),
                    state: r.get(2),
                    since: r.get(3),
                })
                .collect())
        })
    }
}

impl MeetReconcile {
    pub fn new(pool: WorkerPool, livekit: LiveKit, store: Option<S3Store>) -> Self {
        let runner = MeetReconcileRunner::new(
            GatewayMeetWorkerStore(pool),
            livekit,
            store.map(GatewayMeetObjectStore),
        );
        Self { runner }
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        self.runner.run_until(stop).await;
    }

    /// One sweep. Public: the oracle drives exactly one tick.
    pub async fn tick(&self) {
        self.runner.tick().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn meet_reconcile_tick_fails_closed_on_unreachable_pool() {
        let fast = WorkerPool::from_dsn_with(
            "postgres://u:p@127.0.0.1:1/db",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let r = MeetReconcile::new(fast, LiveKit::unconfigured(), None);
        r.tick().await;
    }
}
