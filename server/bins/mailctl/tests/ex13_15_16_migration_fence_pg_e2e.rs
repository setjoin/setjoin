//! EX13-15 / EX13-16 (#1563, #1564). Exercise the offline collector and
//! the worker's PostgreSQL boundaries with synthetic Exchange evidence.

use serde_json::{json, Value};
use setjoin_pg::{operator::OperatorConnection, Param, Row, Type};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, process::Command};

// These two standalone planners use mailctl's existing dependencies. Keep
// the production mapping and checkpoint validation in the test path.
#[path = "../../../crates/domains/mailboxes/src/permission_migrator.rs"]
mod permission_migrator;
#[path = "../../../crates/domains/mailboxes/src/write_fence.rs"]
mod write_fence;

use permission_migrator::{
    plan_permissions_decoupled,
    ExchangePermission::{
        CalendarFolderPermission, GrantSendOnBehalfTo, MailboxPermission, RecipientPermission,
    },
};
use write_fence::{FenceCheckpoint, FenceError, FenceScope, FenceVersion, MailboxFence};

struct CollectorDir(PathBuf);

impl Drop for CollectorDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn source_estate_complete_zero_and_failed_have_equal_counts_but_different_completeness() {
    const PROBE: &str = "EX-MAILBOX-DELEGATION";
    let registry: Value = serde_json::from_str(include_str!("../src/exchange_registry_v1.json"))
        .expect("packaged assessment registry");
    let path = env::temp_dir().join(format!(
        "ex13-estate-{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_microsecond()
    ));
    fs::create_dir(&path).expect("create isolated assessment directory");
    let dir = CollectorDir(path);
    let input = dir.0.join("collector.json");
    for (state, complete) in [("complete_zero", true), ("failed", false)] {
        let probes: Vec<_> = registry["capabilities"]
            .as_array()
            .expect("registry denominator")
            .iter()
            .map(|cap| {
                let status = if cap["id"] == PROBE {
                    state
                } else {
                    "complete_zero"
                };
                json!({"capabilityId": cap["id"], "state": status, "safeFacts": {"count": 0}})
            })
            .collect();
        let collector = json!({
            "schemaVersion": "setjoin.exchange.collector-output/v1",
            "supportCellId": registry["supportCells"][0]["id"],
            "collectedAt": "2026-08-23T00:00:00Z",
            "probes": probes
        });
        fs::write(&input, collector.to_string()).expect("source collector output");
        let output = dir.0.join(state);
        let result = Command::new(env!("CARGO_BIN_EXE_mailctl"))
            .env_clear()
            .envs(env::vars_os().filter(|(key, _)| key == "LLVM_PROFILE_FILE"))
            .args(["exchange", "assess", "collect", "--input"])
            .arg(&input)
            .arg("--output")
            .arg(&output)
            .output()
            .expect("run offline assessment");
        assert!(
            result.status.success(),
            "collector rejected {state}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let report: Value = serde_json::from_slice(
            &fs::read(output.join("report.json")).expect("assessment report"),
        )
        .expect("report JSON");
        let rows = report["rows"].as_array().expect("capability rows");
        assert_eq!(rows.len(), probes.len());
        let delegation = rows
            .iter()
            .find(|r| r["capabilityId"] == PROBE)
            .expect("delegation");
        assert_eq!(delegation["state"], state);
        assert_eq!(report["complete"], complete);
        assert_eq!(report["replacementReady"], false);
    }
}

async fn one(db: &OperatorConnection, sql: &str, params: &[Param<'_>]) -> Row {
    let mut rows = db.query(sql, params).await.expect("fixture query");
    assert_eq!(rows.len(), 1, "expected one row from {sql}");
    rows.pop().expect("one row")
}

async fn account(db: &OperatorConnection, label: &str) -> (i64, i64) {
    let mailbox: i64 = one(db, "SELECT public.mk_account($1)", &[(&label, Type::TEXT)])
        .await
        .get(0);
    let user: i64 = one(
        db,
        "SELECT user_id FROM public.mailboxes WHERE id=$1 AND is_primary",
        &[(&mailbox, Type::INT8)],
    )
    .await
    .get(0);
    assert_ne!(mailbox, user);
    (mailbox, user)
}

// Only the trusted worker may invoke the migration projection. Roll back
// the whole fixture, including publication, audit and calendar side effects.
fn with_ews_job(test: &str, body: impl AsyncFnOnce(&OperatorConnection, FenceScope)) {
    let Some(dsn) = env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        if env::var("REQUIRE_DB").as_deref() == Ok("1") {
            panic!("REQUIRE_DB=1 but {test} needs DB_WORKER_DSN");
        }
        eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test={test}");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let db = OperatorConnection::connect(&dsn)
            .await
            .expect("worker database");
        let role = one(
            &db,
            "SELECT rolname='setjoin_worker' AND rolbypassrls AND NOT rolsuper
                AND session_user = current_user
             FROM pg_catalog.pg_roles WHERE rolname=current_user",
            &[],
        )
        .await;
        assert!(
            role.get::<_, bool>(0),
            "expected dedicated migration worker"
        );
        db.batch("BEGIN").await.expect("start fixture");
        let (mailbox_id, holder_id) = account(&db, "ex13-owner").await;
        let scope = create_ews_job(&db, mailbox_id, holder_id).await;
        body(&db, scope).await;
        db.batch("ROLLBACK").await.expect("discard fixture");
    });
}

async fn create_ews_job(db: &OperatorConnection, mailbox_id: i64, holder_id: i64) -> FenceScope {
    let job = one(
        db,
        "INSERT INTO public.migration_jobs(user_id, target_mailbox_id, source_type)
         SELECT user_id, id, 'ews' FROM public.mailboxes WHERE id=$1 AND user_id=$2
         RETURNING id",
        &[(&mailbox_id, Type::INT8), (&holder_id, Type::INT8)],
    )
    .await;
    let run_id: i64 = job.get(0);
    let binding = one(
        db,
        "SELECT m.domain_id,
                public.migration_source_bind(j.id, 'ews', 'ews:fixture', repeat('a',64))
         FROM public.migration_jobs j JOIN public.mailboxes m
           ON m.id=j.target_mailbox_id AND m.user_id=j.user_id
         WHERE j.id=$1 AND m.id=$2 AND m.user_id=$3",
        &[
            (&run_id, Type::INT8),
            (&mailbox_id, Type::INT8),
            (&holder_id, Type::INT8),
        ],
    )
    .await;
    FenceScope {
        run_id,
        mailbox_id,
        holder_id,
        tenant_id: binding.get(0),
    }
}

// Always present the correct address for each mode, including after revocation.
async fn check_send_modes(
    db: &OperatorConnection,
    scope: FenceScope,
    user: i64,
    granted: Option<&str>,
) {
    for mode in ["send_as", "send_on_behalf"] {
        db.batch("SAVEPOINT submit_mode").await.expect("savepoint");
        let result = db
            .query(
                "SELECT public.mail_submit_identity(u.id, m.id,
                    CASE WHEN $3='send_as' THEN m.email ELSE u.email END, $3, true)->>'permission'
                 FROM public.mailboxes m JOIN public.users u ON u.domain_id=m.domain_id
                 WHERE m.id=$1 AND u.id=$2 AND m.user_id=$4",
                &[
                    (&scope.mailbox_id, Type::INT8),
                    (&user, Type::INT8),
                    (&mode, Type::TEXT),
                    (&scope.holder_id, Type::INT8),
                ],
            )
            .await;
        db.batch("ROLLBACK TO submit_mode; RELEASE submit_mode")
            .await
            .expect("recover after expected authorization errors");
        if Some(mode) == granted {
            let rows = result.expect("explicit send right");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].get::<_, &str>(0), mode);
        } else {
            let denial = result.expect_err("ungranted or revoked send mode");
            assert!(denial.ends_with("(SQLSTATE BZ003)"), "{denial}");
        }
    }
}

#[test]
fn delegate_mapping_preserves_only_explicit_rights_and_denies_sending_after_revoke() {
    with_ews_job("delegate_mapping", async |db, scope| {
        let folder = CalendarFolderPermission {
            calendar_id: 42,
            right: "Delegate",
        };
        for (label, source, expected) in [
            ("reader", MailboxPermission("FullAccess"), "read"),
            ("sender", RecipientPermission("SendAs"), "send_as"),
            ("proxy", GrantSendOnBehalfTo, "send_on_behalf"),
        ] {
            let (_, trustee) = account(db, label).await;
            let plan = plan_permissions_decoupled(scope.mailbox_id, trustee, &[source, folder]);
            assert_eq!((plan.mailbox_id, plan.user_id), (scope.mailbox_id, trustee));
            assert!(plan.calendar_grants.is_empty());
            assert!(plan.remediations.iter().any(|r| r.permission == folder));
            let grants = serde_json::to_value(&plan.mailbox_grants).expect("grant names");
            assert_eq!(grants, json!([expected]));
            let permission = grants[0].as_str().expect("mapped permission");
            for _ in 0..2 {
                one(
                    db,
                    "SELECT public.mailbox_delegate_grant($1, $2, u.email, $3)
                     FROM public.users u JOIN LATERAL public.resolve_identity(u.email) r
                       ON r.user_id=u.id AND r.domain_id=u.domain_id
                     WHERE u.id=$4 AND u.domain_id=$5 AND u.enabled FOR SHARE OF u",
                    &[
                        (&scope.holder_id, Type::INT8),
                        (&plan.mailbox_id, Type::INT8),
                        (&permission, Type::TEXT),
                        (&plan.user_id, Type::INT8),
                        (&scope.tenant_id, Type::INT8),
                    ],
                )
                .await;
            }
            let row = one(
                db,
                "SELECT permission, granted_by FROM public.mailbox_delegates
                 WHERE mailbox_id=$1 AND user_id=$2",
                &[(&scope.mailbox_id, Type::INT8), (&trustee, Type::INT8)],
            )
            .await;
            assert_eq!(row.get::<_, &str>(0), expected);
            assert_eq!(row.get::<_, i64>(1), scope.holder_id);
            check_send_modes(db, scope, trustee, Some(expected)).await;

            one(
                db,
                "SELECT public.mailbox_delegate_revoke($1, $2, $3)",
                &[
                    (&scope.holder_id, Type::INT8),
                    (&scope.mailbox_id, Type::INT8),
                    (&trustee, Type::INT8),
                ],
            )
            .await;
            let remaining = one(
                db,
                "SELECT count(*) FROM public.mailbox_delegates WHERE mailbox_id=$1 AND user_id=$2",
                &[(&scope.mailbox_id, Type::INT8), (&trustee, Type::INT8)],
            )
            .await;
            assert_eq!(remaining.get::<_, i64>(0), 0);
            check_send_modes(db, scope, trustee, None).await;
        }
    });
}

#[test]
fn recurring_meeting_replay_preserves_exact_uid_and_original_slot_across_dst() {
    with_ews_job("recurring_meeting", async |db, scope| {
        const UID: &str = "Review-Cafe\u{301}@example.test";
        const RULE: &str = "FREQ=DAILY;COUNT=4";
        let calendar = one(
            db,
            "INSERT INTO public.calendars(mailbox_id, name, is_default)
             VALUES ($1, 'Migration', true) RETURNING id, gen_random_uuid()::text",
            &[(&scope.mailbox_id, Type::INT8)],
        )
        .await;
        let calendar_id: i64 = calendar.get(0);
        let operation: &str = calendar.get(1);
        let payload = json!([{
            "uid": UID, "title": "Review", "recurrenceRule": RULE,
            "start": "2026-03-07T14:00:00Z", "end": "2026-03-07T15:00:00Z",
            "timeZone": "America/New_York", "organizer": {"email": "organizer@example.test"}
        }])
        .to_string();
        let project = async |payload: &str| -> Result<String, String> {
            let hash = setjoin_backup::hex(&Sha256::digest(payload.as_bytes()));
            let rows = db
                .query(
                    "SELECT public.rust_migration_apply_aux_object(
                       id, $3::text::uuid, 'calendar', 'ews-item-1', 'v1', 'calendar',
                       'upsert', $4, $5::text::jsonb, NULL)->>'outcome'
                     FROM public.migration_jobs WHERE id=$1 AND target_mailbox_id=$2",
                    &[
                        (&scope.run_id, Type::INT8),
                        (&scope.mailbox_id, Type::INT8),
                        (&operation, Type::TEXT),
                        (&hash, Type::TEXT),
                        (&payload, Type::TEXT),
                    ],
                )
                .await?;
            assert_eq!(rows.len(), 1);
            Ok(rows[0].get(0))
        };
        assert_eq!(
            project(&payload).await.expect("initial projection"),
            "imported"
        );
        let master: i64 = one(
            db,
            "SELECT e.id FROM public.calendar_events e
             JOIN public.calendars c ON c.id=e.calendar_id
             JOIN public.migration_object_operations op ON op.target_id=e.id
             WHERE c.mailbox_id=$1 AND c.id=$2 AND op.job_id=$3
               AND op.target_kind='calendar_event' AND op.state='completed'",
            &[
                (&scope.mailbox_id, Type::INT8),
                (&calendar_id, Type::INT8),
                (&scope.run_id, Type::INT8),
            ],
        )
        .await
        .get(0);

        // 09:00 local moves from 14:00 to 13:00 UTC on March 8. The
        // detached meeting keeps that original key even after moving.
        let moved = one(
            db,
            r#"SELECT public.jmap_calendar_event_set_occurrence(
                $1, $2, '2026-03-08 13:00Z', 'this',
                '{"start":"2026-03-10T15:00:00Z","end":"2026-03-10T15:30:00Z"}', $3)->>'ok'"#,
            &[
                (&scope.mailbox_id, Type::INT8),
                (&master, Type::INT8),
                (&scope.holder_id, Type::INT8),
            ],
        )
        .await;
        assert_eq!(moved.get::<_, &str>(0), "true");
        // Reusing the operation ID with a normalized UID changes its content.
        db.batch("SAVEPOINT uid_replay").await.expect("savepoint");
        let alias = payload.replace(UID, "Review-Caf\u{e9}@example.test");
        let conflict = project(&alias).await.expect_err("UID substitution");
        assert!(conflict.ends_with("(SQLSTATE BZ266)"), "{conflict}");
        db.batch("ROLLBACK TO uid_replay; RELEASE SAVEPOINT uid_replay")
            .await
            .expect("discard conflict");
        assert_eq!(project(&payload).await.expect("exact retry"), "replay");

        let rows = db
            .query(
                "SELECT e.id, e.uid, e.rrule, e.timezone, e.parent_event_uid,
                        e.exdate = ARRAY['2026-03-08 13:00Z'::timestamptz] AS original_excluded,
                        e.recurrence_override = '2026-03-08 13:00Z'::timestamptz AS original_key,
                        e.start_at = '2026-03-10 15:00Z'::timestamptz AS moved_start,
                        e.end_at = '2026-03-10 15:30Z'::timestamptz AS moved_end
                 FROM public.calendar_events e JOIN public.calendars c ON c.id=e.calendar_id
                 WHERE c.mailbox_id=$1 AND c.id=$2 ORDER BY e.recurrence_override NULLS FIRST",
                &[(&scope.mailbox_id, Type::INT8), (&calendar_id, Type::INT8)],
            )
            .await
            .expect("read complete series");
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.get::<_, &str>("uid"), UID);
            assert_eq!(row.get::<_, &str>("timezone"), "America/New_York");
        }
        assert_eq!(rows[0].get::<_, i64>("id"), master);
        assert_eq!(rows[0].get::<_, &str>("rrule"), RULE);
        assert!(rows[0].get::<_, bool>("original_excluded"));
        assert_eq!(rows[1].get::<_, &str>("parent_event_uid"), UID);
        assert!(rows[1].get::<_, bool>("original_key"));
        assert!(rows[1].get::<_, bool>("moved_start"));
        assert!(rows[1].get::<_, bool>("moved_end"));
    });
}

// Match the EWS adapter's private ewsFenceV2 envelope. The journal and
// signatures stay outside job progress. Keep the trusted version separately.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFence {
    checkpoint: FenceCheckpoint,
    version: FenceVersion,
    properties: [u8; 32],
}

// Execute the adapter's lock query in the fixture transaction. Only an empty
// result means the job was rejected. A missing or invalid checkpoint must fail.
async fn lock_fenced_job(db: &OperatorConnection, scope: FenceScope) -> Option<StoredFence> {
    let rows = db
        .query(
            include_str!(
                "../../../crates/admin-adapters/src/migration_runner/ews_cutover_lock.sql"
            ),
            &[
                (&scope.run_id, Type::INT8),
                (&scope.mailbox_id, Type::INT8),
                (&scope.tenant_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
            ],
        )
        .await
        .expect("lock EWS job");
    match rows.as_slice() {
        [] => None,
        [row] => Some(
            setjoin_contracts::json::parse_json(row.get::<_, &str>(0).as_bytes())
                .expect("persisted EWS checkpoint"),
        ),
        _ => panic!("multiple rows for one EWS job"),
    }
}

async fn check_fence_denials(db: &OperatorConnection, scope: FenceScope) {
    let foreign = FenceScope {
        tenant_id: scope.tenant_id + 1,
        ..scope
    };
    assert!(lock_fenced_job(db, foreign).await.is_none(), "cross-tenant");
    let (_, holder_id) = account(db, "ex13-other").await;
    let wrong_holder = FenceScope { holder_id, ..scope };
    assert!(
        lock_fenced_job(db, wrong_holder).await.is_none(),
        "wrong holder"
    );

    db.batch("SAVEPOINT disabled_holder")
        .await
        .expect("savepoint");
    one(
        db,
        "UPDATE public.users SET enabled = false
         WHERE id=$1 AND domain_id=$2 AND enabled RETURNING id",
        &[
            (&scope.holder_id, Type::INT8),
            (&scope.tenant_id, Type::INT8),
        ],
    )
    .await;
    assert!(
        lock_fenced_job(db, scope).await.is_none(),
        "disabled holder"
    );
    db.batch("ROLLBACK TO disabled_holder; RELEASE SAVEPOINT disabled_holder")
        .await
        .expect("restore holder");

    // Exercise lifecycle denial independently of the mailbox's enabled flag.
    db.batch("SAVEPOINT suspended_mailbox")
        .await
        .expect("savepoint");
    one(
        db,
        "UPDATE public.feature_toggles SET enabled = true
         WHERE key='feature.mailbox_lifecycle_retention' RETURNING key",
        &[],
    )
    .await;
    one(
        db,
        "UPDATE public.mailbox_lifecycle SET access_state='suspended'
         WHERE mailbox_id=$1 AND bound_user_id=$2 AND access_state='active' RETURNING mailbox_id",
        &[
            (&scope.mailbox_id, Type::INT8),
            (&scope.holder_id, Type::INT8),
        ],
    )
    .await;
    assert!(
        lock_fenced_job(db, scope).await.is_none(),
        "suspended mailbox"
    );
    db.batch("ROLLBACK TO suspended_mailbox; RELEASE SAVEPOINT suspended_mailbox")
        .await
        .expect("restore lifecycle and toggle");
}

#[test]
fn persisted_write_fence_survives_progress_merge_and_rejects_stale_or_altered_evidence() {
    with_ews_job("persisted_write_fence", async |db, scope| {
        let mut gate = MailboxFence::new(scope, 20, 7).expect("new migration");
        let source = gate.version().expect("source version");
        assert_eq!(gate.check_source_commit(source), Ok(()));
        gate.freeze_source(source, 100).expect("freeze after drain");
        let pinned = gate.version().expect("frozen version");
        assert_eq!(pinned.fence_epoch, source.fence_epoch + 1);
        let properties = [9; 32];
        let stored = StoredFence {
            checkpoint: gate.checkpoint(),
            version: pinned,
            properties,
        };
        let progress = json!({"progress": {"ewsFenceV2": stored}});
        let patch = async |scope: FenceScope, phase: &str, patch: Value| {
            let row = one(
                db,
                "SELECT public.migration_orchestrate(id, $3, $4::text::jsonb)->>'status'
                 FROM public.migration_jobs WHERE id=$1 AND target_mailbox_id=$2 AND user_id=$5",
                &[
                    (&scope.run_id, Type::INT8),
                    (&scope.mailbox_id, Type::INT8),
                    (&phase, Type::TEXT),
                    (&patch.to_string(), Type::TEXT),
                    (&scope.holder_id, Type::INT8),
                ],
            )
            .await;
            assert_eq!(row.get::<_, &str>(0), "completed");
        };
        let save_head = async |scope: FenceScope, stored: &StoredFence| {
            let epoch = stored.version.fence_epoch.to_string();
            let authority = stored.checkpoint.authority_epoch.to_string();
            let digest = stored.version.sha256.as_slice();
            let empty_bytes: Option<Vec<u8>> = None;
            let zero_seq: i64 = 0;
            let row = one(
                db,
                "INSERT INTO public.ews_cutover_heads (
                    run_id, tenant_id, mailbox_id, holder_id,
                    fence_epoch, authority_epoch, version_sha256,
                    signed_evidence, journal_sequence, journal_sha256
                 ) VALUES ($1, $2, $3, $4, $5::numeric, $6::numeric, $7, $8, $9, $10)
                 RETURNING run_id",
                &[
                    (&scope.run_id, Type::INT8),
                    (&scope.tenant_id, Type::INT8),
                    (&scope.mailbox_id, Type::INT8),
                    (&scope.holder_id, Type::INT8),
                    (&epoch, Type::TEXT),
                    (&authority, Type::TEXT),
                    (&digest, Type::BYTEA),
                    (&empty_bytes, Type::BYTEA),
                    (&zero_seq, Type::INT8),
                    (&empty_bytes, Type::BYTEA),
                ],
            )
            .await;
            assert_eq!(row.get::<_, i64>(0), scope.run_id);
        };
        assert!(lock_fenced_job(db, scope).await.is_none(), "pending job");
        patch(scope, "complete", json!({})).await;
        db.batch("SAVEPOINT missing_ews_head")
            .await
            .expect("savepoint missing head");
        let missing_err = db
            .query(
                "SELECT public.migration_orchestrate(id, 'progress', $3::text::jsonb)->>'status'
                 FROM public.migration_jobs WHERE id=$1 AND target_mailbox_id=$2 AND user_id=$4",
                &[
                    (&scope.run_id, Type::INT8),
                    (&scope.mailbox_id, Type::INT8),
                    (&progress.to_string(), Type::TEXT),
                    (&scope.holder_id, Type::INT8),
                ],
            )
            .await
            .expect_err("progress with ewsFenceV2 without protected head must fail closed");
        assert!(
            missing_err.to_string().contains("40001")
                || missing_err
                    .to_string()
                    .contains("Missing or inconsistent protected EWS head"),
            "unexpected missing-head error: {missing_err}"
        );
        db.batch("ROLLBACK TO SAVEPOINT missing_ews_head; RELEASE SAVEPOINT missing_ews_head")
            .await
            .expect("rollback missing head savepoint");
        save_head(scope, &stored).await;
        patch(scope, "progress", progress).await;
        patch(scope, "progress", json!({"progress":{"copied": 1}})).await;

        let row = one(
            db,
            "SELECT progress->>'copied' FROM public.migration_jobs
             WHERE id=$1 AND target_mailbox_id=$2 AND user_id=$3",
            &[
                (&scope.run_id, Type::INT8),
                (&scope.mailbox_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
            ],
        )
        .await;
        assert_eq!(row.get::<_, &str>(0), "1");
        check_fence_denials(db, scope).await;
        let saved = lock_fenced_job(db, scope).await.expect("current fence");
        assert_eq!(saved.version, pinned);
        assert_eq!(saved.properties, properties);
        let restore = |checkpoint, version| MailboxFence::restore(checkpoint, version, None, &[]);
        let mut resumed = restore(saved.checkpoint, pinned).expect("resume frozen migration");
        assert_eq!(
            resumed.check_source_commit(source),
            Err(FenceError::EpochMismatch)
        );
        assert_eq!(resumed.check_source_commit(pinned), Err(FenceError::Frozen));
        let target = write_fence::TargetWrite {
            authority_epoch: 7,
            protocol: write_fence::Protocol::Jmap,
            operation_id: [1; 16],
            mailbox_id: scope.mailbox_id,
            object_id: [2; 16],
            before: None,
            after: Some([3; 32]),
        };
        assert_eq!(
            resumed.append(pinned, target),
            Err(FenceError::SourceAuthoritative)
        );
        assert!(resumed.records().is_empty());
        assert_eq!(resumed.version(), Ok(pinned));

        let mut foreign = pinned;
        foreign.scope.mailbox_id += 1;
        assert_eq!(
            restore(saved.checkpoint, foreign).err(),
            Some(FenceError::ScopeMismatch)
        );
        assert_eq!(
            restore(saved.checkpoint, source).err(),
            Some(FenceError::EpochMismatch)
        );
        let mut altered = saved.checkpoint;
        altered.source_frozen_at_unix = None;
        assert_eq!(
            restore(altered, pinned).err(),
            Some(FenceError::InvalidCheckpoint)
        );

        // A newer completed job supersedes this run only once it saves a fence.
        let newer = create_ews_job(db, scope.mailbox_id, scope.holder_id).await;
        assert!(newer.run_id > scope.run_id);
        patch(newer, "complete", json!({})).await;
        let current = lock_fenced_job(db, scope).await.expect("still current");
        assert_eq!(current.version, pinned);

        let mut next =
            MailboxFence::new(newer, pinned.fence_epoch, saved.checkpoint.authority_epoch)
                .expect("successor migration");
        next.freeze_source(next.version().expect("successor version"), 200)
            .expect("freeze successor");
        let successor = StoredFence {
            checkpoint: next.checkpoint(),
            version: next.version().expect("successor frozen version"),
            properties,
        };
        save_head(newer, &successor).await;
        patch(
            newer,
            "progress",
            json!({"progress":{"ewsFenceV2": successor}}),
        )
        .await;
        assert!(lock_fenced_job(db, scope).await.is_none(), "superseded job");
        let current = lock_fenced_job(db, newer).await.expect("successor fence");
        assert_eq!(current.version, successor.version);
    });
}
