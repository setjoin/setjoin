//! Multi-connection concurrent race integration tests (`tokio::join!`) for
//! critical PL/pgSQL reducers (#714 / Spec #691).
//!
//! Every DB test obeys the `REQUIRE_DB=1` fail-closed contract via
//! [`Db::for_case`] and opens independent `tokio_postgres::Client` connections
//! synchronized at a [`tokio::sync::Barrier`] before firing `tokio::join!`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::Value;
use setjoin_conformance::db_gate::{self, DbGate};
use setjoin_conformance::fixture::{self, Account};
use setjoin_conformance::harness::{BoxError, Db};
use tokio::sync::Barrier;
use tokio_postgres::types::Type;
use tokio_postgres::Client;

fn settle<T>(outcome: Result<T, BoxError>, cleanup: Result<(), BoxError>) -> Result<T, BoxError> {
    match (outcome, cleanup) {
        (Ok(v), Ok(())) => Ok(v),
        (Ok(_), Err(c)) => Err(format!("cleanup failed: {c}").into()),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(c)) => Err(format!("{e}; cleanup also failed: {c}").into()),
    }
}

fn pg_sqlstate(err: &tokio_postgres::Error) -> Option<String> {
    err.as_db_error().map(|db| db.code().code().to_string())
}

fn assert_no_pg_deadlock(err: &tokio_postgres::Error, ctx: &str) {
    let code = pg_sqlstate(err);
    assert_ne!(
        code.as_deref(),
        Some("40P01"),
        "{ctx}: unexpected PostgreSQL deadlock (40P01): {err}"
    );
}

#[test]
fn require_db_gate_fails_closed_when_dsn_missing() {
    let gate = db_gate::resolve(|key| match key {
        "REQUIRE_DB" => Some("1".to_owned()),
        _ => None,
    });
    assert_eq!(gate, DbGate::Missing);
}

async fn cleanup_account(c: &Client, acct: &Account) -> Result<(), BoxError> {
    let mut outcome: Result<(), BoxError> = Ok(());
    for sql in [
        "DELETE FROM oauth_tokens WHERE user_id = $1",
        "DELETE FROM sessions WHERE user_id = $1",
        "DELETE FROM mfa_reauth_step_ups WHERE user_id = $1",
        "DELETE FROM session_revocations WHERE user_id = $1",
        "DELETE FROM login_events WHERE user_id = $1",
        "DELETE FROM outbound_queue_hot WHERE mailbox_id = $1",
        "DELETE FROM outbound_queue WHERE mailbox_id = $1",
        "DELETE FROM webhook_publications WHERE subject_mailbox_id = $1",
    ] {
        let param = if sql.contains("mailbox_id") {
            acct.mailbox
        } else {
            acct.user
        };
        let step: Result<(), BoxError> = c
            .execute(sql, &[&param])
            .await
            .map(|_| ())
            .map_err(Into::into);
        outcome = settle(outcome, step);
    }
    let removed: Result<(), BoxError> = fixture::remove(c, acct).await;
    settle(outcome, removed)
}

// -----------------------------------------------------------------------------
// (a) Refresh-token linear rotation (`rust_identity_refresh`)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn refresh_token_linear_rotation_concurrent_race() {
    let Some(db) = Db::for_case("race-refresh-rotation") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let acct = fixture::account(&owner, "race-refresh")
        .await
        .expect("fixture account");

    let run = async {
        let family_id = "11111111-2222-4333-8444-555555555555";
        let root_hash = vec![0xA1u8; 32];

        owner
            .execute(
                "INSERT INTO oauth_tokens(user_id, token_hash, token_type, expires_at, family_id) \
                 VALUES($1, $2, 'refresh', now() + interval '1 hour', $3::text::uuid)",
                &[&acct.user, &root_hash, &family_id],
            )
            .await?;

        let preflight_raw: String = owner
            .query_one(
                "SELECT rust_identity_refresh($1, $2, $3, NULL, NULL, 0, NULL)::text",
                &[&acct.user, &root_hash, &family_id],
            )
            .await?
            .get(0);
        let preflight: Value = serde_json::from_str(&preflight_raw)?;
        assert_eq!(preflight["status"], "mint", "initial preflight must return mint");

        // Phase 1: 8 independent connections race to rotate the exact same token/tip.
        let barrier = Arc::new(Barrier::new(8));
        let run_racer = |idx: u8| {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let root_hash = root_hash.clone();
            let preflight_str = preflight_raw.clone();
            let user_id = acct.user;
            async move {
                let client = db.connect().await?;
                let new_hash = vec![0xB0u8.wrapping_add(idx); 32];
                let new_family = format!("22222222-2222-4333-8444-5555555555{:02x}", idx);
                barrier.wait().await;
                let row = client
                    .query_typed(
                        "SELECT rust_identity_refresh($1, $2, $3, $4::text::jsonb, $5, $6, $7::text::uuid)::text",
                        &[
                            (&user_id, Type::INT8),
                            (&root_hash, Type::BYTEA),
                            (&family_id, Type::TEXT),
                            (&preflight_str, Type::TEXT),
                            (&new_hash, Type::BYTEA),
                            (&3600i64, Type::INT8),
                            (&new_family, Type::TEXT),
                        ],
                    )
                    .await;
                let raw: String = match row {
                    Ok(rows) => rows.into_iter().next().ok_or("missing refresh row")?.get(0),
                    Err(e) => {
                        assert_no_pg_deadlock(&e, "refresh_token phase 1");
                        return Err(BoxError::from(e));
                    }
                };
                let parsed: Value = serde_json::from_str(&raw)?;
                Ok::<(u8, Value), BoxError>((idx, parsed))
            }
        };

        let (r0, r1, r2, r3, r4, r5, r6, r7) = tokio::join!(
            run_racer(0),
            run_racer(1),
            run_racer(2),
            run_racer(3),
            run_racer(4),
            run_racer(5),
            run_racer(6),
            run_racer(7),
        );
        let outcomes = vec![r0?, r1?, r2?, r3?, r4?, r5?, r6?, r7?];

        let mint_count = outcomes
            .iter()
            .filter(|(_, v)| v["status"] == "mint")
            .count();
        let retry_count = outcomes
            .iter()
            .filter(|(_, v)| v["status"] == "retry")
            .count();
        assert_eq!(mint_count, 1, "at most and exactly 1 rotation winner: {outcomes:?}");
        assert_eq!(
            retry_count, 7,
            "all 7 concurrent losers within grace must return retry: {outcomes:?}"
        );

        let row = owner
            .query_one(
                "SELECT count(*)::bigint, \
                        count(*) FILTER (WHERE rotated_at IS NULL AND revoked_at IS NULL)::bigint \
                   FROM oauth_tokens WHERE user_id = $1",
                &[&acct.user],
            )
            .await?;
        let total_tokens: i64 = row.get(0);
        let active_tips: i64 = row.get(1);
        assert_eq!(total_tokens, 2, "must have root + exactly 1 rotated child");
        assert_eq!(active_tips, 1, "must have exactly 1 active unrotated tip");

        // Phase 2: once rotation grace (30s) has elapsed, 4 concurrent stale-parent
        // reuse attempts must all be denied and must revoke the entire session family.
        owner
            .execute(
                "UPDATE oauth_tokens SET rotated_at = now() - interval '60 seconds' \
                  WHERE user_id = $1 AND token_hash = $2",
                &[&acct.user, &root_hash],
            )
            .await?;

        let reuse_barrier = Arc::new(Barrier::new(4));
        let run_reuse = |idx: u8| {
            let db = &db;
            let barrier = Arc::clone(&reuse_barrier);
            let root_hash = root_hash.clone();
            let preflight_str = preflight_raw.clone();
            let user_id = acct.user;
            async move {
                let client = db.connect().await?;
                let new_hash = vec![0xC0u8.wrapping_add(idx); 32];
                let new_family = format!("33333333-2222-4333-8444-5555555555{:02x}", idx);
                barrier.wait().await;
                let raw: String = client
                    .query_one(
                        "SELECT rust_identity_refresh($1, $2, $3, $4::text::jsonb, $5, $6, $7::text::uuid)::text",
                        &[
                            &user_id,
                            &root_hash,
                            &family_id,
                            &preflight_str,
                            &new_hash,
                            &3600i64,
                            &new_family,
                        ],
                    )
                    .await
                    .map_err(|e| {
                        assert_no_pg_deadlock(&e, "refresh_token phase 2");
                        BoxError::from(e)
                    })?
                    .get(0);
                let parsed: Value = serde_json::from_str(&raw)?;
                Ok::<Value, BoxError>(parsed)
            }
        };

        let (s0, s1, s2, s3) = tokio::join!(run_reuse(0), run_reuse(1), run_reuse(2), run_reuse(3));
        for res in [s0?, s1?, s2?, s3?] {
            assert_eq!(res["status"], "denied", "stale reuse must be denied: {res}");
        }

        let live_after_reuse: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM oauth_tokens WHERE user_id = $1 AND revoked_at IS NULL",
                &[&acct.user],
            )
            .await?
            .get(0);
        assert_eq!(
            live_after_reuse, 0,
            "stale parent reuse outside grace must revoke the active child token"
        );

        Ok::<(), BoxError>(())
    }
    .await;

    let cleanup = cleanup_account(&owner, &acct).await;
    settle(run, cleanup).expect("refresh_token_linear_rotation_concurrent_race");
}

// -----------------------------------------------------------------------------
// (b) Guest-invite accept vs revoke racing (`rust_guest_invite_accept_*` vs `rust_guest_invite_revoke`)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn guest_invite_accept_vs_revoke_concurrent_race() {
    let Some(db) = Db::for_case("race-guest-invite-accept-revoke") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let host_acct = fixture::account(&owner, "race-guest-host")
        .await
        .expect("host fixture account");
    let mut created_guests: Vec<i64> = Vec::new();
    let mut created_role_group: Option<i64> = None;

    let run = async {
        let guest_domain_id: i64 = owner
            .query_one("SELECT id FROM domains WHERE name = 'guest.invalid'", &[])
            .await?
            .get(0);

        let rg_name = format!("race-guest-mgr-{}", host_acct.user);
        let role_group_id: i64 = owner
            .query_one(
                "INSERT INTO admin_role_groups(name, permissions) \
                 VALUES($1, ARRAY['guests.manage']) RETURNING id",
                &[&rg_name],
            )
            .await?
            .get(0);
        created_role_group = Some(role_group_id);

        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id, role_group_id, domain_override, granted_by, eligible) \
                 VALUES($1, $2, $3, $1, FALSE)",
                &[&host_acct.user, &role_group_id, &host_acct.domain],
            )
            .await?;

        let common_digest = vec![0x5Au8; 32];

        for round in 0..6u32 {
            let unique: String = owner
                .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
                .await?
                .get(0);
            let guest_email = format!("race-guest-{round}-{unique}@guest.example");
            let token_hash = format!("race-invite-token-{round}-{unique}");

            let guest_user_id: i64 = owner
                .query_one(
                    "INSERT INTO users(username, domain_id, email, display_name, password_hash, enabled, sync_source) \
                     VALUES($1, $2, $1, 'Race Guest', 'x', FALSE, 'local') RETURNING id",
                    &[&guest_email, &guest_domain_id],
                )
                .await?
                .get(0);
            created_guests.push(guest_user_id);

            owner
                .execute(
                    "INSERT INTO guest_accounts(user_id, invited_email, invited_by, invited_by_email, host_domain_id, status) \
                     VALUES($1, $2, $3, $4, $5, 'invited')",
                    &[
                        &guest_user_id,
                        &guest_email,
                        &host_acct.user,
                        &format!("race-guest-host@oracle-{unique}.test"),
                        &host_acct.domain,
                    ],
                )
                .await?;

            let invite_id: i64 = owner
                .query_one(
                    "INSERT INTO guest_invites(guest_user_id, token_hash, host_domain_id, created_by, created_by_email, expires_at) \
                     VALUES($1, $2, $3, $4, 'host@race.test', now() + interval '1 hour') RETURNING id",
                    &[&guest_user_id, &token_hash, &host_acct.domain, &host_acct.user],
                )
                .await?
                .get(0);

            let barrier = Arc::new(Barrier::new(4));

            let run_accept = || {
                let db = &db;
                let barrier = Arc::clone(&barrier);
                let token_hash = token_hash.clone();
                let common_digest = common_digest.clone();
                async move {
                    let client = db.connect().await?;
                    barrier.wait().await;
                    client.batch_execute("BEGIN").await?;
                    let read_res = client
                        .query_typed(
                            "SELECT rust_guest_invite_accept_read($1, $2, $3, $4, $5, $6)::text",
                            &[
                                (&guest_user_id, Type::INT8),
                                (&token_hash, Type::TEXT),
                                (&"Str0ng!RacePass#2026", Type::TEXT),
                                (&false, Type::BOOL),
                                (&false, Type::BOOL),
                                (&common_digest, Type::BYTEA),
                            ],
                        )
                        .await;
                    let read_raw: String = match read_res {
                        Ok(rows) => rows.into_iter().next().ok_or("missing accept_read row")?.get(0),
                        Err(e) => {
                            let _ = client.batch_execute("ROLLBACK").await;
                            assert_no_pg_deadlock(&e, "guest_invite accept_read");
                            return Err(BoxError::from(e));
                        }
                    };
                    let read_val: Value = serde_json::from_str(&read_raw)?;
                    if read_val["status"] == "ready" {
                        let finish_res = client
                            .query_typed(
                                "SELECT rust_guest_invite_accept_finish($1, $2, $3, $4, NULL)::text",
                                &[
                                    (&guest_user_id, Type::INT8),
                                    (&invite_id, Type::INT8),
                                    (&token_hash, Type::TEXT),
                                    (&"$2b$10$raceTestDummyBcryptHash000000000000000000000000000000", Type::TEXT),
                                ],
                            )
                            .await;
                        let finish_raw: String = match finish_res {
                            Ok(rows) => rows.into_iter().next().ok_or("missing accept_finish row")?.get(0),
                            Err(e) => {
                                let _ = client.batch_execute("ROLLBACK").await;
                                assert_no_pg_deadlock(&e, "guest_invite accept_finish");
                                return Err(BoxError::from(e));
                            }
                        };
                        client.batch_execute("COMMIT").await?;
                        let finish_val: Value = serde_json::from_str(&finish_raw)?;
                        Ok::<String, BoxError>(
                            finish_val["status"]
                                .as_str()
                                .unwrap_or("unknown")
                                .to_owned(),
                        )
                    } else {
                        client.batch_execute("COMMIT").await?;
                        Ok::<String, BoxError>(
                            read_val["status"].as_str().unwrap_or("unknown").to_owned(),
                        )
                    }
                }
            };

            let run_revoke = || {
                let db = &db;
                let barrier = Arc::clone(&barrier);
                let actor_id = host_acct.user;
                async move {
                    let client = db.connect().await?;
                    barrier.wait().await;
                    client.batch_execute("BEGIN").await?;
                    let res = client
                        .query_typed(
                            "SELECT rust_guest_invite_revoke($1, $2, $3)",
                            &[
                                (&actor_id, Type::INT8),
                                (&guest_user_id, Type::INT8),
                                (&invite_id, Type::INT8),
                            ],
                        )
                        .await;
                    let status: String = match res {
                        Ok(rows) => rows.into_iter().next().ok_or("missing revoke row")?.get(0),
                        Err(e) => {
                            let _ = client.batch_execute("ROLLBACK").await;
                            assert_no_pg_deadlock(&e, "guest_invite revoke");
                            return Err(BoxError::from(e));
                        }
                    };
                    client.batch_execute("COMMIT").await?;
                    Ok::<String, BoxError>(status)
                }
            };

            let (a0, a1, r0, r1) = if round % 2 == 0 {
                tokio::join!(run_accept(), run_accept(), run_revoke(), run_revoke())
            } else {
                let (r0, a0, r1, a1) =
                    tokio::join!(run_revoke(), run_accept(), run_revoke(), run_accept());
                (a0, a1, r0, r1)
            };

            let accepts = [a0?, a1?];
            let revokes = [r0?, r1?];

            let accept_wins = accepts.iter().filter(|s| s.as_str() == "accepted").count();
            let revoke_wins = revokes.iter().filter(|s| s.as_str() == "revoked").count();
            assert_eq!(
                accept_wins + revoke_wins,
                1,
                "round {round}: strictly one winner between accept {accepts:?} and revoke {revokes:?}"
            );

            let row = owner
                .query_one(
                    "SELECT gi.terminal_reason, ga.status, u.enabled \
                       FROM guest_invites gi \
                       JOIN guest_accounts ga ON ga.user_id = gi.guest_user_id \
                       JOIN users u ON u.id = gi.guest_user_id \
                      WHERE gi.id = $1",
                    &[&invite_id],
                )
                .await?;
            let reason: Option<String> = row.get(0);
            let ga_status: String = row.get(1);
            let user_enabled: bool = row.get(2);

            if accept_wins == 1 {
                assert!(accepts.iter().any(|s| s == "accepted"));
                assert!(accepts.iter().filter(|s| s.as_str() == "reject").count() == 1);
                assert!(revokes.iter().all(|s| s == "not_found"));
                assert_eq!(reason.as_deref(), Some("accepted"));
                assert_eq!(ga_status, "active");
                assert!(user_enabled);
            } else {
                assert!(accepts.iter().all(|s| s == "reject"));
                assert!(revokes.iter().any(|s| s == "revoked"));
                assert!(revokes.iter().filter(|s| s.as_str() == "not_found").count() == 1);
                assert_eq!(reason.as_deref(), Some("revoked"));
                assert_eq!(ga_status, "invited");
                assert!(!user_enabled);
            }
        }

        Ok::<(), BoxError>(())
    }
    .await;

    let cleanup = async {
        let mut outcome: Result<(), BoxError> = Ok(());
        for gid in created_guests {
            for sql in [
                "DELETE FROM password_history WHERE user_id = $1",
                "DELETE FROM guest_invites WHERE guest_user_id = $1",
                "DELETE FROM guest_accounts WHERE user_id = $1",
                "DELETE FROM users WHERE id = $1",
            ] {
                let step = owner
                    .execute(sql, &[&gid])
                    .await
                    .map(|_| ())
                    .map_err(Into::into);
                outcome = settle(outcome, step);
            }
        }
        let step = owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id = $1",
                &[&host_acct.user],
            )
            .await
            .map(|_| ())
            .map_err(Into::into);
        outcome = settle(outcome, step);
        if let Some(rg_id) = created_role_group {
            let step = owner
                .execute("DELETE FROM admin_role_groups WHERE id = $1", &[&rg_id])
                .await
                .map(|_| ())
                .map_err(Into::into);
            outcome = settle(outcome, step);
        }
        let removed = cleanup_account(&owner, &host_acct).await;
        settle(outcome, removed)
    }
    .await;

    settle(run, cleanup).expect("guest_invite_accept_vs_revoke_concurrent_race");
}

// -----------------------------------------------------------------------------
// (c) Mailbox quota / send-limit contention (`check_quota` + `send` / `smtp_submission_send`)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn mailbox_send_limit_and_byte_quota_concurrent_race() {
    let Some(db) = Db::for_case("race-mailbox-quota-send-limit") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let sender = fixture::account(&owner, "race-quota-sender")
        .await
        .expect("sender fixture");
    let rcpt = fixture::account(&owner, "race-quota-rcpt")
        .await
        .expect("rcpt fixture");

    let run = async {
        let sender_email: String = owner
            .query_one(
                "SELECT email FROM mailboxes WHERE id = $1",
                &[&sender.mailbox],
            )
            .await?
            .get(0);
        let rcpt_email: String = owner
            .query_one("SELECT email FROM mailboxes WHERE id = $1", &[&rcpt.mailbox])
            .await?
            .get(0);

        // Part 1: Tight daily sending_quota_day = 3 across 8 concurrent callers
        // (4 via send(), 4 via smtp_submission_send()).
        let seeded_utc_date: String = owner
            .query_one("SELECT CURRENT_DATE::text", &[])
            .await?
            .get(0);
        owner
            .execute(
                "UPDATE mailboxes \
                    SET sending_quota_day = 3, sending_sent_today = 0, sending_quota_reset_at = CURRENT_DATE \
                  WHERE id = $1",
                &[&sender.mailbox],
            )
            .await?;

        let barrier_send = Arc::new(Barrier::new(8));
        let ext_to = r#"[{"email":"ext-sink@remote.invalid"}]"#;
        let ext_env = r#"["ext-sink@remote.invalid"]"#;
        let empty_json = "[]";

        // Connect before entering the barrier so a failed checkout cannot
        // strand seven other waiters. Both paths use the runtime worker role.
        let mut workers = Vec::new();
        for _ in 0..8 {
            workers.push(smtp_racer(&db).await?);
        }
        let run_send_limit = |idx: u32, use_smtp_wrapper: bool| {
            let client = &workers[idx as usize];
            let barrier = Arc::clone(&barrier_send);
            let sender_user = sender.user;
            let sender_mb = sender.mailbox;
            let from_addr = sender_email.clone();
            async move {
                let raw_ref = format!("race/raw/{idx}");
                let msg_id = format!("<race-send-{idx}@local.test>");
                let subject = format!("Race Send {idx}");
                let body = format!("Race body {idx}");
                barrier.wait().await;

                let (label, res) = if use_smtp_wrapper {
                    (
                        "smtp_submission_send",
                        client
                            .query_typed(
                                "SELECT message_id FROM smtp_submission_send(\
                                    $1, $2, $3, $4, $5, $6::text::jsonb, $7::text::jsonb, $8::text::jsonb, \
                                    $9, NULL, NULL, $10, NULL, $11, FALSE, NULL, $12::text::jsonb)",
                                &[
                                    (&sender_user, Type::INT8),
                                    (&sender_mb, Type::INT8),
                                    (&raw_ref, Type::TEXT),
                                    (&msg_id, Type::TEXT),
                                    (&from_addr, Type::TEXT),
                                    (&ext_to, Type::TEXT),
                                    (&empty_json, Type::TEXT),
                                    (&empty_json, Type::TEXT),
                                    (&subject, Type::TEXT),
                                    (&body, Type::TEXT),
                                    (&120i64, Type::INT8),
                                    (&ext_env, Type::TEXT),
                                ],
                            )
                            .await,
                    )
                } else {
                    (
                        "send",
                        client
                            .query_typed(
                                "SELECT send(\
                                    $1, $2, $3, $4, $5, $6::text::jsonb, $7::text::jsonb, $8::text::jsonb, \
                                    $9, NULL, NULL, $10, NULL, $11, FALSE, NULL)",
                                &[
                                    (&sender_user, Type::INT8),
                                    (&sender_mb, Type::INT8),
                                    (&raw_ref, Type::TEXT),
                                    (&msg_id, Type::TEXT),
                                    (&from_addr, Type::TEXT),
                                    (&ext_to, Type::TEXT),
                                    (&empty_json, Type::TEXT),
                                    (&empty_json, Type::TEXT),
                                    (&subject, Type::TEXT),
                                    (&body, Type::TEXT),
                                    (&120i64, Type::INT8),
                                ],
                            )
                            .await,
                    )
                };
                match res {
                    Ok(rows) => {
                        assert_eq!(rows.len(),1,"{label} must return exactly one row");
                        let id: Option<i64> = rows[0].get(0);
                        assert!(id.is_some(), "{label} must commit a message_id");
                        Ok::<Result<(), String>, BoxError>(Ok(()))
                    }
                    Err(e) => {
                        assert_no_pg_deadlock(&e, &format!("{label} send_limit"));
                        let code = pg_sqlstate(&e).ok_or_else(|| BoxError::from(e))?;
                        Ok(Err(code))
                    }
                }
            }
        };

        let (s0, s1, s2, s3, s4, s5, s6, s7) = tokio::join!(
            run_send_limit(0, false),
            run_send_limit(1, true),
            run_send_limit(2, false),
            run_send_limit(3, true),
            run_send_limit(4, false),
            run_send_limit(5, true),
            run_send_limit(6, false),
            run_send_limit(7, true),
        );
        let send_results = vec![s0?, s1?, s2?, s3?, s4?, s5?, s6?, s7?];
        drop(workers);
        let send_ok = send_results.iter().filter(|r| r.is_ok()).count();
        let send_bz004 = send_results
            .iter()
            .filter(|r| matches!(r, Err(code) if code == "BZ004"))
            .count();
        assert_eq!(send_ok, 3, "exactly 3 sends must succeed under quota=3: {send_results:?}");
        assert_eq!(send_bz004, 5, "all 5 losers must fail with BZ004: {send_results:?}");

        let sender_after_send = owner
            .query_one(
                "SELECT sending_sent_today, sending_quota_reset_at::text FROM mailboxes WHERE id = $1",
                &[&sender.mailbox],
            )
            .await?;
        let sent_today: i32 = sender_after_send.get(0);
        let reset_at_after_send: String = sender_after_send.get(1);
        assert_eq!(
            reset_at_after_send, seeded_utc_date,
            "sending_quota_reset_at must stay on the seeded UTC date (avoiding midnight-rollover skew)"
        );
        assert_eq!(sent_today, 3, "sending_sent_today must equal exact committed count (zero lost updates)");

        let sent_msgs: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM messages m \
                   JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
                   JOIN tags t ON t.id = mt.tag_id \
                  WHERE m.mailbox_id = $1 AND t.name = 'Sent'",
                &[&sender.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(sent_msgs, 3, "exactly 3 Sent copies committed");

        let queued_hot: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM outbound_queue_hot WHERE mailbox_id = $1",
                &[&sender.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(queued_hot, 3, "exactly 3 outbound queue rows committed");

        // Part 2: Tight byte quota_bytes = 2500 on local recipient across 6 concurrent
        // 1000-byte deliveries via send() -> deliver() -> check_quota() + used_bytes update.
        let seeded_part2_utc_date: String = owner
            .query_one("SELECT CURRENT_DATE::text", &[])
            .await?
            .get(0);
        owner
            .execute(
                "UPDATE mailboxes \
                    SET sending_quota_day = 100, sending_sent_today = 0, sending_quota_reset_at = CURRENT_DATE \
                  WHERE id = $1",
                &[&sender.mailbox],
            )
            .await?;
        owner
            .execute(
                "UPDATE mailboxes SET used_bytes = 0, quota_bytes = 2500 WHERE id = $1",
                &[&rcpt.mailbox],
            )
            .await?;

        let local_to = format!(r#"[{{"email":"{rcpt_email}"}}]"#);
        let barrier_bytes = Arc::new(Barrier::new(6));
        let run_byte_quota = |idx: u32| {
            let db = &db;
            let barrier = Arc::clone(&barrier_bytes);
            let sender_user = sender.user;
            let sender_mb = sender.mailbox;
            let from_addr = sender_email.clone();
            let to_json = local_to.clone();
            async move {
                let client = db.connect().await?;
                let raw_ref = format!("race/bytes/{idx}");
                let msg_id = format!("<race-bytes-{idx}@local.test>");
                let subject = format!("Race Bytes {idx}");
                let body = format!("Race bytes body {idx}");
                barrier.wait().await;
                let res = client
                    .query_typed(
                        "SELECT send(\
                            $1, $2, $3, $4, $5, $6::text::jsonb, $7::text::jsonb, $8::text::jsonb, \
                            $9, NULL, NULL, $10, NULL, $11, FALSE, NULL)",
                        &[
                            (&sender_user, Type::INT8),
                            (&sender_mb, Type::INT8),
                            (&raw_ref, Type::TEXT),
                            (&msg_id, Type::TEXT),
                            (&from_addr, Type::TEXT),
                            (&to_json, Type::TEXT),
                            (&empty_json, Type::TEXT),
                            (&empty_json, Type::TEXT),
                            (&subject, Type::TEXT),
                            (&body, Type::TEXT),
                            (&1000i64, Type::INT8),
                        ],
                    )
                    .await;
                match res {
                    Ok(_) => Ok::<Result<(), String>, BoxError>(Ok(())),
                    Err(e) => {
                        assert_no_pg_deadlock(&e, "send byte_quota");
                        let code = pg_sqlstate(&e).ok_or_else(|| BoxError::from(e))?;
                        Ok(Err(code))
                    }
                }
            }
        };

        let (b0, b1, b2, b3, b4, b5) = tokio::join!(
            run_byte_quota(0),
            run_byte_quota(1),
            run_byte_quota(2),
            run_byte_quota(3),
            run_byte_quota(4),
            run_byte_quota(5),
        );
        let byte_results = vec![b0?, b1?, b2?, b3?, b4?, b5?];
        let byte_ok = byte_results.iter().filter(|r| r.is_ok()).count();
        let byte_bz001 = byte_results
            .iter()
            .filter(|r| matches!(r, Err(code) if code == "BZ001"))
            .count();
        assert_eq!(byte_ok, 2, "at most and exactly 2 1000B deliveries fit in 2500B quota: {byte_results:?}");
        assert_eq!(byte_bz001, 4, "all 4 over-quota deliveries must reject with BZ001: {byte_results:?}");

        let rcpt_row = owner
            .query_one(
                "SELECT used_bytes, quota_bytes FROM mailboxes WHERE id = $1",
                &[&rcpt.mailbox],
            )
            .await?;
        let used_bytes: i64 = rcpt_row.get(0);
        let quota_bytes: i64 = rcpt_row.get(1);
        assert_eq!(used_bytes, 2000, "used_bytes must equal exact committed bytes (2 * 1000)");
        assert!(used_bytes <= quota_bytes, "used_bytes must never exceed quota_bytes");

        let sender_after_bytes = owner
            .query_one(
                "SELECT sending_sent_today, sending_quota_reset_at::text FROM mailboxes WHERE id = $1",
                &[&sender.mailbox],
            )
            .await?;
        let sender_sent_after_bytes: i32 = sender_after_bytes.get(0);
        let reset_at_after_bytes: String = sender_after_bytes.get(1);
        assert_eq!(
            reset_at_after_bytes, seeded_part2_utc_date,
            "sending_quota_reset_at must stay on the seeded UTC date in Part 2 (avoiding midnight-rollover skew)"
        );
        assert_eq!(
            sender_sent_after_bytes, 2,
            "rolled-back BZ001 deliveries must not increment sending_sent_today"
        );

        // Verify check_quota() also respects exact remaining headroom (500B left, 501B rejected).
        let fits_500: bool = owner
            .query_one("SELECT check_quota($1, 500)", &[&rcpt.mailbox])
            .await?
            .get(0);
        let fits_501: bool = owner
            .query_one("SELECT check_quota($1, 501)", &[&rcpt.mailbox])
            .await?
            .get(0);
        assert!(fits_500, "exact remaining 500B must fit");
        assert!(!fits_501, "501B must exceed 2500B quota");

        Ok::<(), BoxError>(())
    }
    .await;

    let c1 = cleanup_account(&owner, &sender).await;
    let c2 = cleanup_account(&owner, &rcpt).await;
    settle(run, settle(c1, c2)).expect("mailbox_send_limit_and_byte_quota_concurrent_race");
}

// -----------------------------------------------------------------------------
// (d) `WorkQueue` `FOR UPDATE SKIP LOCKED` claim/reclaim (`work_queue_claim`, `work_queue_reclaim_expired`)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn work_queue_skip_locked_claim_and_reclaim_concurrent_race() {
    let Some(db) = Db::for_case("race-workqueue-skip-locked") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let unique: String = owner
        .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
        .await
        .expect("uuid")
        .get(0);
    let kind = format!("race.wq.{unique}");

    let run = async {
        // 1. 60 pending items ready to claim.
        for i in 0..60i32 {
            let payload = serde_json::json!({ "seq": i }).to_string();
            owner
                .query_typed(
                    "SELECT work_item_id FROM public.work_enqueue($1, $2::text::jsonb, NULL, now(), 0::smallint, 5)",
                    &[(&kind, Type::TEXT), (&payload, Type::TEXT)],
                )
                .await?;
        }

        // 2. 12 expired leases eligible for reclaim (attempts=1 < max_attempts=5),
        //    4 poison-pill expired leases (attempts=5 >= max_attempts=5 -> DLQ),
        //    and 4 active leases that must NOT be claimed or reclaimed.
        let mut active_ids = Vec::new();
        for i in 0..12i32 {
            let payload = serde_json::json!({ "expired_reclaim": i }).to_string();
            owner
                .query_typed(
                    "INSERT INTO public.work_items \
                        (kind, payload, status, locked_by, lease_expires_at, attempts, max_attempts, claim_generation) \
                     VALUES ($1, $2::text::jsonb, 'leased', 'crashed-worker', now() - interval '10 seconds', 1, 5, 1)",
                    &[(&kind, Type::TEXT), (&payload, Type::TEXT)],
                )
                .await?;
        }
        for i in 0..4i32 {
            let payload = serde_json::json!({ "poison_pill": i }).to_string();
            owner
                .query_typed(
                    "INSERT INTO public.work_items \
                        (kind, payload, status, locked_by, lease_expires_at, attempts, max_attempts, claim_generation, last_error) \
                     VALUES ($1, $2::text::jsonb, 'leased', 'crashed-worker', now() - interval '10 seconds', 5, 5, 5, 'boom')",
                    &[(&kind, Type::TEXT), (&payload, Type::TEXT)],
                )
                .await?;
        }
        for i in 0..4i32 {
            let payload = serde_json::json!({ "active_live": i }).to_string();
            let id: i64 = owner
                .query_typed(
                    "INSERT INTO public.work_items \
                        (kind, payload, status, locked_by, lease_expires_at, attempts, max_attempts, claim_generation) \
                     VALUES ($1, $2::text::jsonb, 'leased', 'active-holder', now() + interval '120 seconds', 1, 5, 1) \
                     RETURNING id",
                    &[(&kind, Type::TEXT), (&payload, Type::TEXT)],
                )
                .await?
                .into_iter()
                .next()
                .ok_or("missing active id")?
                .get(0);
            active_ids.push(id);
        }

        // 6 competing claimers + 2 competing reclaimers start together via Barrier + tokio::join!
        let barrier = Arc::new(Barrier::new(8));
        let reclaimers_remaining = Arc::new(AtomicUsize::new(2));

        let run_claimer = |worker_idx: u32| {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let reclaimers_remaining = Arc::clone(&reclaimers_remaining);
            let kinds = vec![kind.clone()];
            async move {
                let client = db.connect().await?;
                let worker_id = format!("race-worker-{worker_idx}");
                let mut claimed_ids = Vec::new();
                barrier.wait().await;

                loop {
                    let rows = client
                        .query_typed(
                            "SELECT id FROM public.work_queue_claim($1, $2, 7, 120, NULL)",
                            &[(&worker_id, Type::TEXT), (&kinds, Type::TEXT_ARRAY)],
                        )
                        .await
                        .map_err(|e| {
                            assert_no_pg_deadlock(&e, "work_queue_claim");
                            BoxError::from(e)
                        })?;

                    if rows.is_empty() {
                        if reclaimers_remaining.load(Ordering::Acquire) == 0 {
                            // One final check after reclaimers have finished so no reclaimed
                            // item is left unclaimed.
                            let tail = client
                                .query_typed(
                                    "SELECT id FROM public.work_queue_claim($1, $2, 7, 120, NULL)",
                                    &[(&worker_id, Type::TEXT), (&kinds, Type::TEXT_ARRAY)],
                                )
                                .await
                                .map_err(|e| {
                                    assert_no_pg_deadlock(&e, "work_queue_claim tail");
                                    BoxError::from(e)
                                })?;
                            if tail.is_empty() {
                                break;
                            }
                            for r in tail {
                                claimed_ids.push(r.get::<_, i64>(0));
                            }
                        } else {
                            tokio::task::yield_now().await;
                        }
                    } else {
                        for r in rows {
                            claimed_ids.push(r.get::<_, i64>(0));
                        }
                    }
                }
                Ok::<Vec<i64>, BoxError>(claimed_ids)
            }
        };

        let run_reclaimer = || {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let reclaimers_remaining = Arc::clone(&reclaimers_remaining);
            async move {
                let client = db.connect().await?;
                let mut reclaimed_total = 0i32;
                let mut dead_total = 0i32;
                barrier.wait().await;

                loop {
                    let row = client
                        .query_typed(
                            "SELECT reclaimed, dead_lettered FROM public.work_queue_reclaim_expired(5)",
                            &[],
                        )
                        .await
                        .map_err(|e| {
                            assert_no_pg_deadlock(&e, "work_queue_reclaim_expired");
                            BoxError::from(e)
                        })?
                        .into_iter()
                        .next()
                        .ok_or("missing reclaim row")?;
                    let rec: i32 = row.get(0);
                    let dead: i32 = row.get(1);
                    if rec == 0 && dead == 0 {
                        break;
                    }
                    reclaimed_total += rec;
                    dead_total += dead;
                }
                reclaimers_remaining.fetch_sub(1, Ordering::Release);
                Ok::<(i32, i32), BoxError>((reclaimed_total, dead_total))
            }
        };

        let (c0, c1, c2, c3, c4, c5, rec0, rec1) = tokio::join!(
            run_claimer(0),
            run_claimer(1),
            run_claimer(2),
            run_claimer(3),
            run_claimer(4),
            run_claimer(5),
            run_reclaimer(),
            run_reclaimer(),
        );

        let (r0_rec, r0_dead) = rec0?;
        let (r1_rec, r1_dead) = rec1?;
        assert!(
            r0_rec + r1_rec >= 12,
            "at least the 12 expired items of kind {kind} must be reclaimed (got {})",
            r0_rec + r1_rec
        );
        assert!(
            r0_dead + r1_dead >= 4,
            "at least the 4 poison-pill items of kind {kind} must be dead-lettered (got {})",
            r0_dead + r1_dead
        );

        let mut all_claimed = Vec::new();
        for res in [c0, c1, c2, c3, c4, c5] {
            all_claimed.extend(res?);
        }
        let unique_claimed: HashSet<i64> = all_claimed.iter().copied().collect();
        assert_eq!(
            all_claimed.len(),
            72,
            "60 pending + 12 reclaimed = 72 eligible items claimed total"
        );
        assert_eq!(
            unique_claimed.len(),
            72,
            "zero double-claim of any item across 6 competing workers"
        );

        for active_id in &active_ids {
            assert!(
                !unique_claimed.contains(active_id),
                "active lease {active_id} must never be claimed by competing workers"
            );
        }

        let remaining_pending: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM public.work_items WHERE kind = $1 AND status = 'pending'",
                &[&kind],
            )
            .await?
            .get(0);
        assert_eq!(remaining_pending, 0, "every eligible item must be claimed");

        let untouched_active: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM public.work_items \
                  WHERE id = ANY($1) AND status = 'leased' AND locked_by = 'active-holder' AND claim_generation = 1",
                &[&active_ids],
            )
            .await?
            .get(0);
        assert_eq!(untouched_active, 4, "all 4 active leases must stay untouched");

        let reclaimed_claimed: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM public.work_items \
                  WHERE kind = $1 AND status = 'leased' AND locked_by LIKE 'race-worker-%' \
                    AND attempts = 2 AND claim_generation = 2",
                &[&kind],
            )
            .await?
            .get(0);
        assert_eq!(
            reclaimed_claimed, 12,
            "exact 12 expired items of kind {kind} must be reclaimed and claimed once"
        );

        let dlq_count: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM public.work_dead_letters WHERE kind = $1 AND attempts = 5",
                &[&kind],
            )
            .await?
            .get(0);
        assert_eq!(dlq_count, 4, "exact 4 poison-pill rows in work_dead_letters");

        Ok::<(), BoxError>(())
    }
    .await;

    let cleanup = async {
        let mut outcome: Result<(), BoxError> = Ok(());
        for (sql, param) in [
            ("DELETE FROM public.work_items WHERE kind = $1", &kind),
            ("DELETE FROM public.work_dead_letters WHERE kind = $1", &kind),
            (
                "DELETE FROM public.notify_intents WHERE channel = 'work' AND payload IN ($1, 'reclaimed')",
                &kind,
            ),
        ] {
            let step = owner.execute(sql, &[param]).await.map(|_| ()).map_err(Into::into);
            outcome = settle(outcome, step);
        }
        outcome
    }
    .await;

    settle(run, cleanup).expect("work_queue_skip_locked_claim_and_reclaim_concurrent_race");
}

// -----------------------------------------------------------------------------
// (e) Drive concurrent file-version writes (`drive_file_put_version`)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn drive_concurrent_file_version_writes_create_conflict_siblings() {
    let Some(db) = Db::for_case("race-drive-conflict-sibling") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let owner_acct = fixture::account(&owner, "race-drive-owner")
        .await
        .expect("owner fixture");
    let peer_acct = fixture::account(&owner, "race-drive-peer")
        .await
        .expect("peer fixture");
    let mut created_space: Option<i64> = None;
    let mut registered_chunks: Vec<String> = Vec::new();

    let run = async {
        let unique: String = owner
            .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
            .await?
            .get(0);

        let space_name = format!("RaceDrive-{unique}");
        let space_id: i64 = owner
            .query_one(
                "SELECT drive_space_create($1, $2, 'regular')",
                &[&owner_acct.user, &space_name],
            )
            .await?
            .get(0);
        created_space = Some(space_id);

        owner
            .query_one(
                "SELECT drive_member_grant($1, $2, $3, 'editor')",
                &[&owner_acct.user, &space_id, &peer_acct.user],
            )
            .await?;

        let file_node_id: i64 = owner
            .query_one(
                "SELECT drive_node_create($1, $2, NULL, 'file', 'race-doc.bin')",
                &[&owner_acct.user, &space_id],
            )
            .await?
            .get(0);

        // Register base chunk and commit base version v1.
        let base_chunk = format!("{:032x}{unique}", 0x10u128);
        let base_content = format!("{:032x}{unique}", 0x20u128);
        registered_chunks.push(base_chunk.clone());

        owner
            .query_one(
                "SELECT drive_chunk_register($1, $2, $3, 10)",
                &[&owner_acct.user, &space_id, &base_chunk],
            )
            .await?;

        let base_manifest = serde_json::json!([{ "sha256": base_chunk, "size": 10 }]).to_string();
        let v1_raw: String = owner
            .query_typed(
                "SELECT drive_file_put_version($1, $2, $3, 10, 'application/octet-stream', NULL, $4::text::jsonb, 'base', 'base-dev', NULL)::text",
                &[
                    (&owner_acct.user, Type::INT8),
                    (&file_node_id, Type::INT8),
                    (&base_content, Type::TEXT),
                    (&base_manifest, Type::TEXT),
                ],
            )
            .await?
            .into_iter()
            .next()
            .ok_or("missing v1 row")?
            .get(0);
        let v1_json: Value = serde_json::from_str(&v1_raw)?;
        let v1_id = v1_json["versionId"].as_i64().ok_or("missing v1 versionId")?;
        assert_eq!(v1_json["conflict"], false);

        // Pre-register 4 distinct chunks for 4 concurrent writers racing from base v1.
        let mut writer_specs = Vec::new();
        for idx in 0..4u32 {
            let author_id = if idx % 2 == 0 {
                owner_acct.user
            } else {
                peer_acct.user
            };
            let chunk_sha = format!("{:032x}{unique}", 0xA0u128 + u128::from(idx));
            let content_sha = format!("{:032x}{unique}", 0xB0u128 + u128::from(idx));
            registered_chunks.push(chunk_sha.clone());
            owner
                .query_one(
                    "SELECT drive_chunk_register($1, $2, $3, 10)",
                    &[&author_id, &space_id, &chunk_sha],
                )
                .await?;
            writer_specs.push((author_id, chunk_sha, content_sha, format!("dev-{idx}")));
        }

        let barrier = Arc::new(Barrier::new(4));
        let run_writer = |idx: usize| {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let (author_id, chunk_sha, content_sha, dev_label) = writer_specs[idx].clone();
            async move {
                let client = db.connect().await?;
                let manifest =
                    serde_json::json!([{ "sha256": chunk_sha, "size": 10 }]).to_string();
                let note = format!("concurrent write {idx}");
                barrier.wait().await;
                let res = client
                    .query_typed(
                        "SELECT drive_file_put_version($1, $2, $3, 10, 'application/octet-stream', $4, $5::text::jsonb, $6, $7, NULL)::text",
                        &[
                            (&author_id, Type::INT8),
                            (&file_node_id, Type::INT8),
                            (&content_sha, Type::TEXT),
                            (&v1_id, Type::INT8),
                            (&manifest, Type::TEXT),
                            (&note, Type::TEXT),
                            (&dev_label, Type::TEXT),
                        ],
                    )
                    .await;
                let raw: String = match res {
                    Ok(rows) => rows.into_iter().next().ok_or("missing put_version row")?.get(0),
                    Err(e) => {
                        assert_no_pg_deadlock(&e, "drive_file_put_version");
                        return Err(BoxError::from(e));
                    }
                };
                let parsed: Value = serde_json::from_str(&raw)?;
                Ok::<Value, BoxError>(parsed)
            }
        };

        let (w0, w1, w2, w3) = tokio::join!(
            run_writer(0),
            run_writer(1),
            run_writer(2),
            run_writer(3),
        );
        let outcomes = vec![w0?, w1?, w2?, w3?];

        let winners: Vec<&Value> = outcomes
            .iter()
            .filter(|v| v["conflict"] == false)
            .collect();
        let conflicts: Vec<&Value> = outcomes
            .iter()
            .filter(|v| v["conflict"] == true)
            .collect();

        assert_eq!(
            winners.len(),
            1,
            "strictly 1 writer may advance main head from base v1: {outcomes:?}"
        );
        assert_eq!(
            conflicts.len(),
            3,
            "the 3 concurrent writers must produce conflict siblings instead of last-writer-wins: {outcomes:?}"
        );

        let winner_vid = winners[0]["versionId"]
            .as_i64()
            .ok_or("missing winner versionId")?;
        assert!(
            winners[0]["branchId"].is_null(),
            "main head winner must have null branchId"
        );
        assert_eq!(winners[0]["headVersionId"].as_i64(), Some(winner_vid));

        for c in &conflicts {
            assert_eq!(
                c["headVersionId"].as_i64(),
                Some(winner_vid),
                "conflict sibling must not overwrite main head: {c}"
            );
            assert!(
                c["branchId"].as_i64().is_some(),
                "conflict sibling must create an auto-branch: {c}"
            );
            assert_ne!(c["versionId"].as_i64(), Some(winner_vid));
        }

        let live_head: i64 = owner
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id = $1",
                &[&file_node_id],
            )
            .await?
            .get(0);
        assert_eq!(live_head, winner_vid);

        let ver_row = owner
            .query_one(
                "SELECT count(*)::bigint, \
                        count(*) FILTER (WHERE conflict_of = $2)::bigint \
                   FROM drive_file_versions WHERE file_node_id = $1",
                &[&file_node_id, &winner_vid],
            )
            .await?;
        let total_versions: i64 = ver_row.get(0);
        let sibling_count: i64 = ver_row.get(1);
        assert_eq!(total_versions, 5, "base v1 + 1 winner + 3 conflict siblings = 5");
        assert_eq!(sibling_count, 3, "all 3 conflict siblings reference winner_vid");

        let auto_branches: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM drive_file_branches \
                  WHERE file_node_id = $1 AND auto_created = TRUE AND forked_from_version_id = $2",
                &[&file_node_id, &v1_id],
            )
            .await?
            .get(0);
        assert_eq!(auto_branches, 3, "3 auto-created branches forked from v1");

        let chunk_refs: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM drive_version_chunks vc \
                   JOIN drive_file_versions fv ON fv.id = vc.version_id \
                  WHERE fv.file_node_id = $1",
                &[&file_node_id],
            )
            .await?
            .get(0);
        assert_eq!(chunk_refs, 5, "zero data loss: all 5 versions retain their chunk manifests");

        let space_used: i64 = owner
            .query_one(
                "SELECT used_bytes FROM drive_spaces WHERE id = $1",
                &[&space_id],
            )
            .await?
            .get(0);
        assert_eq!(space_used, 50, "exact space quota accounting (5 * 10B = 50B)");

        Ok::<(), BoxError>(())
    }
    .await;

    let cleanup = async {
        let mut outcome: Result<(), BoxError> = Ok(());
        if let Some(space_id) = created_space {
            let step = owner
                .execute("DELETE FROM drive_nodes WHERE space_id = $1", &[&space_id])
                .await
                .map(|_| ())
                .map_err(Into::into);
            outcome = settle(outcome, step);
            let step = owner
                .batch_execute(&format!(
                    "BEGIN; SET LOCAL session_replication_role = replica; \
                     DELETE FROM drive_audit_log WHERE space_id = {space_id}; COMMIT;"
                ))
                .await
                .map_err(Into::into);
            outcome = settle(outcome, step);
            let step = owner
                .execute("DELETE FROM drive_spaces WHERE id = $1", &[&space_id])
                .await
                .map(|_| ())
                .map_err(Into::into);
            outcome = settle(outcome, step);
        }
        if !registered_chunks.is_empty() {
            let step = owner
                .execute(
                    "DELETE FROM drive_chunks WHERE scope_key = 'g' AND sha256 = ANY($1)",
                    &[&registered_chunks],
                )
                .await
                .map(|_| ())
                .map_err(Into::into);
            outcome = settle(outcome, step);
        }
        let c1 = cleanup_account(&owner, &owner_acct).await;
        let c2 = cleanup_account(&owner, &peer_acct).await;
        settle(outcome, settle(c1, c2))
    }
    .await;

    settle(run, cleanup).expect("drive_concurrent_file_version_writes_create_conflict_siblings");
}

// -----------------------------------------------------------------------------
// (f) Notes domain concurrency / deadlock proofs (E03 / V012, #999)
//     C-01 stale save conflict copy, C-02 same-key idempotent replay,
//     C-03 concurrent tree moves, C-04 concurrent create ordering,
//     C-07 save vs delete serialization. Uses independent connections with a
//     Barrier + tokio::join! and asserts no PostgreSQL 40P01 deadlock.
// -----------------------------------------------------------------------------

fn notes_uuid(user: i64, suffix: u32) -> String {
    format!("{:08x}-0000-4000-8000-{suffix:012x}", user as u32)
}

async fn notes_owner_session(db: &Db) -> Result<Client, BoxError> {
    let owner = db.connect().await?;
    owner
        .execute(
            "SELECT pg_advisory_lock(hashtext('setjoin_notes_concurrency_v1'))",
            &[],
        )
        .await?;
    Ok(owner)
}

async fn notes_setup_owner(owner: &Client, acct: &Account) -> Result<(), BoxError> {
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = true WHERE key = 'feature.notes'",
            &[],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO user_app_entitlements (user_id, app, enabled) VALUES ($1, 'notes', true) \
             ON CONFLICT (user_id, app) DO UPDATE SET enabled = true",
            &[&acct.user],
        )
        .await?;
    Ok(())
}

async fn notes_seed(
    owner: &Client,
    acct: &Account,
    suffix: u32,
    with_page: bool,
) -> Result<(String, String, Option<String>), BoxError> {
    let notebook = notes_uuid(acct.user, suffix);
    let section = notes_uuid(acct.user, suffix + 1);
    owner
        .query_typed(
            "INSERT INTO notes_notebooks (id, owner_user_id, kind, title) \
             VALUES ($1::text::uuid, $2::bigint, 'standard', 'Race Notebook')",
            &[(&notebook, Type::TEXT), (&acct.user, Type::INT8)],
        )
        .await?;
    owner
        .query_typed(
            "INSERT INTO notes_sections (id, notebook_id, title, position, is_default) \
             VALUES ($1::text::uuid, $2::text::uuid, 'Race Section', 0, false)",
            &[(&section, Type::TEXT), (&notebook, Type::TEXT)],
        )
        .await?;
    let page = if with_page {
        let page = notes_uuid(acct.user, suffix + 2);
        owner
            .query_typed(
                "INSERT INTO notes_pages (id, owner_user_id, notebook_id, section_id, \
                    parent_page_id, position, title, content, content_schema_version, \
                    search_text, revision, categories) \
                 VALUES ($1::text::uuid, $2::bigint, $3::text::uuid, $4::text::uuid, \
                    NULL, 1024, 'Race Page', \
                    '{\"type\":\"doc\",\"content\":[]}'::text::jsonb, 1, '', 1, ARRAY[]::text[])",
                &[
                    (&page, Type::TEXT),
                    (&acct.user, Type::INT8),
                    (&notebook, Type::TEXT),
                    (&section, Type::TEXT),
                ],
            )
            .await?;
        Some(page)
    } else {
        None
    };
    Ok((notebook, section, page))
}

async fn notes_racer_client(db: &Db, user: i64) -> Result<Client, BoxError> {
    let client = db.connect().await?;
    let user_text = user.to_string();
    client
        .query_typed(
            "SELECT set_config('app.current_user_id', $1, false)",
            &[(&user_text, Type::TEXT)],
        )
        .await?;
    Ok(client)
}

async fn notes_parse_row(rows: Vec<tokio_postgres::Row>) -> Result<Value, BoxError> {
    let raw: String = rows
        .into_iter()
        .next()
        .ok_or("missing notes reducer row")?
        .get(0);
    Ok(serde_json::from_str(&raw)?)
}

#[allow(clippy::too_many_arguments)]
async fn notes_call_save(
    client: &Client,
    user: i64,
    page: &str,
    base: i64,
    title: &str,
    content: &str,
    categories: &Vec<String>,
    color: Option<&str>,
    operation: &str,
    digest: &str,
) -> Result<Value, BoxError> {
    let color_owned: Option<String> = color.map(str::to_owned);
    let request: Option<String> = None;
    let ip: Option<String> = None;
    let rows = client
        .query_typed(
            "SELECT notes_page_save($1::bigint,$2::text::uuid,$3::bigint,$4::text,$5::text::jsonb,\
             $6::text[],$7::text,$8::text::uuid,$9::text,$10::text,$11::text::inet)::text",
            &[
                (&user, Type::INT8),
                (&page, Type::TEXT),
                (&base, Type::INT8),
                (&title, Type::TEXT),
                (&content, Type::TEXT),
                (categories, Type::TEXT_ARRAY),
                (&color_owned, Type::TEXT),
                (&operation, Type::TEXT),
                (&digest, Type::TEXT),
                (&request, Type::TEXT),
                (&ip, Type::TEXT),
            ],
        )
        .await?;
    notes_parse_row(rows).await
}

#[allow(clippy::too_many_arguments)]
async fn notes_call_move(
    client: &Client,
    user: i64,
    page: &str,
    target_section: &str,
    target_parent: Option<&str>,
    before: Option<&str>,
    after: Option<&str>,
    expected_source: i64,
    expected_target: i64,
    operation: &str,
    digest: &str,
) -> Result<Value, BoxError> {
    let parent_owned: Option<String> = target_parent.map(str::to_owned);
    let before_owned: Option<String> = before.map(str::to_owned);
    let after_owned: Option<String> = after.map(str::to_owned);
    let request: Option<String> = None;
    let ip: Option<String> = None;
    let rows = client
        .query_typed(
            "SELECT notes_page_move($1::bigint,$2::text::uuid,$3::text::uuid,$4::text::uuid,\
             $5::text::uuid,$6::text::uuid,$7::bigint,$8::bigint,$9::text::uuid,$10::text,\
             $11::text,$12::text::inet)::text",
            &[
                (&user, Type::INT8),
                (&page, Type::TEXT),
                (&target_section, Type::TEXT),
                (&parent_owned, Type::TEXT),
                (&before_owned, Type::TEXT),
                (&after_owned, Type::TEXT),
                (&expected_source, Type::INT8),
                (&expected_target, Type::INT8),
                (&operation, Type::TEXT),
                (&digest, Type::TEXT),
                (&request, Type::TEXT),
                (&ip, Type::TEXT),
            ],
        )
        .await?;
    notes_parse_row(rows).await
}

async fn notes_call_create(
    client: &Client,
    user: i64,
    section: &str,
    title: &str,
    operation: &str,
    digest: &str,
) -> Result<Value, BoxError> {
    let parent: Option<String> = None;
    let before: Option<String> = None;
    let after: Option<String> = None;
    let request: Option<String> = None;
    let ip: Option<String> = None;
    let content = "{\"type\":\"doc\",\"content\":[]}";
    let rows = client
        .query_typed(
            "SELECT notes_page_create($1::bigint,$2::text::uuid,$3::text,$4::text::jsonb,\
             $5::text::uuid,$6::text::uuid,$7::text::uuid,$8::text::uuid,$9::text,$10::text,\
             $11::text::inet)::text",
            &[
                (&user, Type::INT8),
                (&section, Type::TEXT),
                (&title, Type::TEXT),
                (&content, Type::TEXT),
                (&parent, Type::TEXT),
                (&before, Type::TEXT),
                (&after, Type::TEXT),
                (&operation, Type::TEXT),
                (&digest, Type::TEXT),
                (&request, Type::TEXT),
                (&ip, Type::TEXT),
            ],
        )
        .await?;
    notes_parse_row(rows).await
}

async fn notes_call_delete(
    client: &Client,
    user: i64,
    page: &str,
    operation: &str,
    digest: &str,
) -> Result<Value, BoxError> {
    let request: Option<String> = None;
    let ip: Option<String> = None;
    let rows = client
        .query_typed(
            "SELECT notes_page_delete($1::bigint,$2::text::uuid,$3::text::uuid,$4::text,\
             $5::text,$6::text::inet)::text",
            &[
                (&user, Type::INT8),
                (&page, Type::TEXT),
                (&operation, Type::TEXT),
                (&digest, Type::TEXT),
                (&request, Type::TEXT),
                (&ip, Type::TEXT),
            ],
        )
        .await?;
    notes_parse_row(rows).await
}

fn notes_error_code(err: &BoxError) -> Option<String> {
    let pg = err.downcast_ref::<tokio_postgres::Error>()?;
    pg_sqlstate(pg)
}

fn notes_assert_error_not_deadlock(err: &BoxError, ctx: &str) {
    if let Some(pg) = err.downcast_ref::<tokio_postgres::Error>() {
        assert_no_pg_deadlock(pg, ctx);
    }
}

async fn notes_cleanup(owner: &Client, acct: &Account) -> Result<(), BoxError> {
    let mut outcome: Result<(), BoxError> = Ok(());
    let step = owner
        .execute("SELECT notes_purge_user($1)", &[&acct.user])
        .await
        .map(|_| ())
        .map_err(Into::into);
    outcome = settle(outcome, step);
    let step = owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id = $1 AND app = 'notes'",
            &[&acct.user],
        )
        .await
        .map(|_| ())
        .map_err(Into::into);
    outcome = settle(outcome, step);
    let step = owner
        .execute(
            "UPDATE feature_toggles SET enabled = false WHERE key = 'feature.notes'",
            &[],
        )
        .await
        .map(|_| ())
        .map_err(Into::into);
    outcome = settle(outcome, step);
    let step = owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role = replica; \
             DELETE FROM notes_audit_log WHERE actor_user_id = {}; COMMIT;",
            acct.user
        ))
        .await
        .map_err(Into::into);
    settle(outcome, step)
}

#[tokio::test]
async fn notes_concurrent_stale_saves_create_exactly_one_conflict_copy() {
    let Some(db) = Db::for_case("race-notes-c01-conflict-copy") else {
        return;
    };
    let owner = match notes_owner_session(&db).await {
        Ok(owner) => owner,
        Err(err) => panic!("owner connect failed: {err}"),
    };
    let acct = fixture::account(&owner, "race-notes-c01")
        .await
        .expect("notes account");
    let run = async {
        notes_setup_owner(&owner, &acct).await?;
        let (_notebook, section, page) = notes_seed(&owner, &acct, 0x10, true).await?;
        let page = page.ok_or("missing seeded page")?;
        let barrier = Arc::new(Barrier::new(2));
        let content = "{\"type\":\"doc\",\"content\":[{\"type\":\"paragraph\",\"content\":[{\"type\":\"text\",\"text\":\"head\"}]}]}";
        let racer = |idx: u8| {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let page = page.clone();
            let user = acct.user;
            let content = content.to_owned();
            async move {
                let client = notes_racer_client(db, user).await?;
                barrier.wait().await;
                let categories: Vec<String> = Vec::new();
                let operation = notes_uuid(user, 0x100 + u32::from(idx));
                let digest = if idx == 0 {
                    "a".repeat(64)
                } else {
                    "b".repeat(64)
                };
                let title = format!("Race Save {idx}");
                let outcome = notes_call_save(
                    &client,
                    user,
                    &page,
                    1,
                    &title,
                    &content,
                    &categories,
                    None,
                    &operation,
                    &digest,
                )
                .await;
                match outcome {
                    Ok(value) => Ok::<(u8, Value), BoxError>((idx, value)),
                    Err(err) => {
                        notes_assert_error_not_deadlock(&err, "notes C-01");
                        Err(err)
                    }
                }
            }
        };
        let (r0, r1) = tokio::join!(racer(0), racer(1));
        let outcomes = vec![r0?, r1?];
        let saved = outcomes
            .iter()
            .filter(|(_, value)| value["outcome"] == "saved")
            .count();
        let conflicts = outcomes
            .iter()
            .filter(|(_, value)| value["outcome"] == "conflict_copy")
            .count();
        assert_eq!(saved, 1, "exactly one save wins: {outcomes:?}");
        assert_eq!(
            conflicts, 1,
            "exactly one stale save creates a conflict copy: {outcomes:?}"
        );

        let (revision, conflict_of): (i64, Option<String>) = {
            let row = owner
                .query_one(
                    "SELECT revision, conflict_of_page_id::text FROM notes_pages WHERE id = $1::text::uuid",
                    &[&page],
                )
                .await?;
            (row.get(0), row.get(1))
        };
        assert_eq!(revision, 2, "head page advanced exactly once");
        assert_eq!(conflict_of, None, "head page is not a conflict copy");
        let conflict_row = owner
            .query_one(
                "SELECT count(*)::bigint, \
                        count(*) FILTER (WHERE conflict_of_page_id = $2::text::uuid \
                                           AND conflict_base_revision = 1 AND revision = 1)::bigint \
                   FROM notes_pages WHERE section_id = $1::text::uuid",
                &[&section, &page],
            )
            .await?;
        let total: i64 = conflict_row.get(0);
        let conflict_copies: i64 = conflict_row.get(1);
        assert_eq!(total, 2, "head + one conflict copy in the section");
        assert_eq!(
            conflict_copies, 1,
            "conflict copy points at head/base revision 1"
        );
        let tree_version: i64 = owner
            .query_one(
                "SELECT tree_version FROM notes_sections WHERE id = $1::text::uuid",
                &[&section],
            )
            .await?
            .get(0);
        assert_eq!(tree_version, 1, "conflict copy bumps section tree_version once");
        let audit_rows: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM notes_audit_log \
                 WHERE actor_user_id = $1 AND action IN ('page.save','page.conflict_copy')",
                &[&acct.user],
            )
            .await?
            .get(0);
        assert_eq!(audit_rows, 2, "one page.save + one page.conflict_copy audit row");
        Ok::<(), BoxError>(())
    }
    .await;
    let mut cleanup = notes_cleanup(&owner, &acct).await;
    cleanup = settle(cleanup, cleanup_account(&owner, &acct).await);
    settle(run, cleanup).expect("notes_concurrent_stale_saves_create_exactly_one_conflict_copy");
}

#[tokio::test]
async fn notes_concurrent_same_idempotency_key_replays_one_commit() {
    let Some(db) = Db::for_case("race-notes-c02-idempotent") else {
        return;
    };
    let owner = match notes_owner_session(&db).await {
        Ok(owner) => owner,
        Err(err) => panic!("owner connect failed: {err}"),
    };
    let acct = fixture::account(&owner, "race-notes-c02")
        .await
        .expect("notes account");
    let run = async {
        notes_setup_owner(&owner, &acct).await?;
        let (_notebook, section, page) = notes_seed(&owner, &acct, 0x20, true).await?;
        let page = page.ok_or("missing seeded page")?;
        let barrier = Arc::new(Barrier::new(2));
        let operation = notes_uuid(acct.user, 0x200);
        let digest = "c".repeat(64);
        let content = "{\"type\":\"doc\",\"content\":[]}";
        let racer = || {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let page = page.clone();
            let operation = operation.clone();
            let digest = digest.clone();
            let user = acct.user;
            async move {
                let client = notes_racer_client(db, user).await?;
                barrier.wait().await;
                let categories: Vec<String> = Vec::new();
                let outcome = notes_call_save(
                    &client,
                    user,
                    &page,
                    1,
                    "Idempotent Race",
                    content,
                    &categories,
                    None,
                    &operation,
                    &digest,
                )
                .await;
                match outcome {
                    Ok(value) => Ok::<Value, BoxError>(value),
                    Err(err) => {
                        notes_assert_error_not_deadlock(&err, "notes C-02");
                        Err(err)
                    }
                }
            }
        };
        let (r0, r1) = tokio::join!(racer(), racer());
        let v0 = r0?;
        let v1 = r1?;
        assert_eq!(v0["outcome"], "saved", "{v0:?}");
        assert_eq!(v1["outcome"], "saved", "{v1:?}");
        assert_eq!(
            v0["revision"],
            serde_json::json!(2),
            "replay returns original revision: {v0:?}"
        );
        assert_eq!(
            v1["revision"],
            serde_json::json!(2),
            "replay returns original revision: {v1:?}"
        );
        assert_eq!(v0["pageId"], v1["pageId"]);
        let row = owner
            .query_one(
                "SELECT (SELECT revision FROM notes_pages WHERE id = $1::text::uuid)::bigint, \
                        (SELECT count(*) FROM notes_pages WHERE section_id = $2::text::uuid)::bigint, \
                        (SELECT count(*) FROM notes_operation_receipts \
                          WHERE owner_user_id = $3 AND operation_id = $4::text::uuid)::bigint, \
                        (SELECT count(*) FROM notes_audit_log \
                          WHERE actor_user_id = $3 AND action = 'page.save')::bigint",
                &[&page, &section, &acct.user, &operation],
            )
            .await?;
        assert_eq!(row.get::<_, i64>(0), 2, "single revision bump");
        assert_eq!(row.get::<_, i64>(1), 1, "no duplicate/conflict page");
        assert_eq!(row.get::<_, i64>(2), 1, "single receipt row");
        assert_eq!(row.get::<_, i64>(3), 1, "single page.save audit row");
        let tree_version: i64 = owner
            .query_one(
                "SELECT tree_version FROM notes_sections WHERE id = $1::text::uuid",
                &[&section],
            )
            .await?
            .get(0);
        assert_eq!(tree_version, 0, "idempotent replay never bumps tree_version");
        Ok::<(), BoxError>(())
    }
    .await;
    let mut cleanup = notes_cleanup(&owner, &acct).await;
    cleanup = settle(cleanup, cleanup_account(&owner, &acct).await);
    settle(run, cleanup).expect("notes_concurrent_same_idempotency_key_replays_one_commit");
}

#[tokio::test]
async fn notes_concurrent_moves_serialize_without_deadlock_or_duplicate_positions() {
    let Some(db) = Db::for_case("race-notes-c03-moves") else {
        return;
    };
    let owner = match notes_owner_session(&db).await {
        Ok(owner) => owner,
        Err(err) => panic!("owner connect failed: {err}"),
    };
    let acct = fixture::account(&owner, "race-notes-c03")
        .await
        .expect("notes account");
    let run = async {
        notes_setup_owner(&owner, &acct).await?;
        let (notebook, section, page_a) = notes_seed(&owner, &acct, 0x30, true).await?;
        let page_a = page_a.ok_or("missing seeded page")?;
        let page_b = notes_uuid(acct.user, 0x33);
        owner
            .query_typed(
                "INSERT INTO notes_pages (id, owner_user_id, notebook_id, section_id, \
                    parent_page_id, position, title, content, content_schema_version, \
                    search_text, revision, categories) \
                 VALUES ($1::text::uuid, $2::bigint, $3::text::uuid, $4::text::uuid, \
                    NULL, 2048, 'Race Page B', \
                    '{\"type\":\"doc\",\"content\":[]}'::text::jsonb, 1, '', 1, ARRAY[]::text[])",
                &[
                    (&page_b, Type::TEXT),
                    (&acct.user, Type::INT8),
                    (&notebook, Type::TEXT),
                    (&section, Type::TEXT),
                ],
            )
            .await?;
        let barrier = Arc::new(Barrier::new(2));
        // Both racers produce the same final order (B before A) but use
        // different move primitives and the same initial expectedTreeVersion=0.
        let racer = |idx: u8| {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let section = section.clone();
            let page_a = page_a.clone();
            let page_b = page_b.clone();
            let user = acct.user;
            async move {
                let client = notes_racer_client(db, user).await?;
                barrier.wait().await;
                let operation = notes_uuid(user, 0x300 + u32::from(idx));
                let digest = if idx == 0 {
                    "d".repeat(64)
                } else {
                    "e".repeat(64)
                };
                let outcome = if idx == 0 {
                    notes_call_move(
                        &client,
                        user,
                        &page_b,
                        &section,
                        None,
                        Some(&page_a),
                        None,
                        0,
                        0,
                        &operation,
                        &digest,
                    )
                    .await
                } else {
                    notes_call_move(
                        &client,
                        user,
                        &page_a,
                        &section,
                        None,
                        None,
                        Some(&page_b),
                        0,
                        0,
                        &operation,
                        &digest,
                    )
                    .await
                };
                match outcome {
                    Ok(value) => Ok::<Result<Value, String>, BoxError>(Ok(value)),
                    Err(err) => {
                        notes_assert_error_not_deadlock(&err, "notes C-03");
                        match notes_error_code(&err) {
                            Some(code) => Ok(Err(code)),
                            None => Err(err),
                        }
                    }
                }
            }
        };
        let (r0, r1) = tokio::join!(racer(0), racer(1));
        let o0 = r0?;
        let o1 = r1?;
        let mut moved = 0usize;
        let mut conflicts = 0usize;
        for outcome in [&o0, &o1] {
            match outcome {
                Ok(value) => {
                    if value["outcome"] == "moved" {
                        moved += 1;
                    }
                }
                Err(code) => {
                    if code == "BZ338" {
                        conflicts += 1;
                    }
                }
            }
        }
        assert_eq!(moved, 1, "exactly one move wins: {o0:?} {o1:?}");
        assert_eq!(
            conflicts, 1,
            "the loser receives retryable BZ338 tree conflict: {o0:?} {o1:?}"
        );
        let rows = owner
            .query(
                "SELECT id::text, position FROM notes_pages WHERE section_id = $1::text::uuid \
                  ORDER BY position, id",
                &[&section],
            )
            .await?;
        assert_eq!(rows.len(), 2);
        let first: String = rows[0].get(0);
        let second: String = rows[1].get(0);
        assert_eq!(first, page_b, "B ends before A");
        assert_eq!(second, page_a);
        let pos_a: i64 = rows[1].get(1);
        let pos_b: i64 = rows[0].get(1);
        assert!(
            pos_b < pos_a && pos_b >= 0,
            "positions remain ordered and unique"
        );
        let tree_version: i64 = owner
            .query_one(
                "SELECT tree_version FROM notes_sections WHERE id = $1::text::uuid",
                &[&section],
            )
            .await?
            .get(0);
        assert_eq!(tree_version, 1, "only the winning move bumps tree_version");
        Ok::<(), BoxError>(())
    }
    .await;
    let mut cleanup = notes_cleanup(&owner, &acct).await;
    cleanup = settle(cleanup, cleanup_account(&owner, &acct).await);
    settle(run, cleanup)
        .expect("notes_concurrent_moves_serialize_without_deadlock_or_duplicate_positions");
}

#[tokio::test]
async fn notes_concurrent_page_creates_keep_unique_positions() {
    let Some(db) = Db::for_case("race-notes-c04-create") else {
        return;
    };
    let owner = match notes_owner_session(&db).await {
        Ok(owner) => owner,
        Err(err) => panic!("owner connect failed: {err}"),
    };
    let acct = fixture::account(&owner, "race-notes-c04")
        .await
        .expect("notes account");
    let run = async {
        notes_setup_owner(&owner, &acct).await?;
        let (_notebook, section, _page) = notes_seed(&owner, &acct, 0x40, false).await?;
        let barrier = Arc::new(Barrier::new(2));
        let racer = |idx: u8| {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let section = section.clone();
            let user = acct.user;
            async move {
                let client = notes_racer_client(db, user).await?;
                barrier.wait().await;
                let operation = notes_uuid(user, 0x400 + u32::from(idx));
                let digest = if idx == 0 {
                    "f".repeat(64)
                } else {
                    "1".repeat(64)
                };
                let title = format!("Race Create {idx}");
                let outcome =
                    notes_call_create(&client, user, &section, &title, &operation, &digest).await;
                match outcome {
                    Ok(value) => Ok::<Value, BoxError>(value),
                    Err(err) => {
                        notes_assert_error_not_deadlock(&err, "notes C-04");
                        Err(err)
                    }
                }
            }
        };
        let (r0, r1) = tokio::join!(racer(0), racer(1));
        let v0 = r0?;
        let v1 = r1?;
        assert_eq!(v0["outcome"], "created", "{v0:?}");
        assert_eq!(v1["outcome"], "created", "{v1:?}");
        let rows = owner
            .query(
                "SELECT position FROM notes_pages WHERE section_id = $1::text::uuid \
                  ORDER BY position",
                &[&section],
            )
            .await?;
        assert_eq!(rows.len(), 2, "both concurrent creates committed");
        let p0: i64 = rows[0].get(0);
        let p1: i64 = rows[1].get(0);
        assert!(
            p0 < p1,
            "concurrent creates received distinct ordered positions: {p0}, {p1}"
        );
        let tree_version: i64 = owner
            .query_one(
                "SELECT tree_version FROM notes_sections WHERE id = $1::text::uuid",
                &[&section],
            )
            .await?
            .get(0);
        assert_eq!(tree_version, 2, "each create bumps tree_version once");
        Ok::<(), BoxError>(())
    }
    .await;
    let mut cleanup = notes_cleanup(&owner, &acct).await;
    cleanup = settle(cleanup, cleanup_account(&owner, &acct).await);
    settle(run, cleanup).expect("notes_concurrent_page_creates_keep_unique_positions");
}

#[tokio::test]
async fn notes_concurrent_save_and_delete_serialize_without_orphans() {
    let Some(db) = Db::for_case("race-notes-c07-save-delete") else {
        return;
    };
    let owner = match notes_owner_session(&db).await {
        Ok(owner) => owner,
        Err(err) => panic!("owner connect failed: {err}"),
    };
    let acct = fixture::account(&owner, "race-notes-c07")
        .await
        .expect("notes account");
    let run = async {
        notes_setup_owner(&owner, &acct).await?;
        let (_notebook, section, page) = notes_seed(&owner, &acct, 0x50, true).await?;
        let page = page.ok_or("missing seeded page")?;
        let barrier = Arc::new(Barrier::new(2));
        let saver = {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let page = page.clone();
            let user = acct.user;
            async move {
                let client = notes_racer_client(db, user).await?;
                barrier.wait().await;
                let categories: Vec<String> = Vec::new();
                let operation = notes_uuid(user, 0x500);
                let outcome = notes_call_save(
                    &client,
                    user,
                    &page,
                    1,
                    "Concurrent Save",
                    "{\"type\":\"doc\",\"content\":[]}",
                    &categories,
                    None,
                    &operation,
                    &"2".repeat(64),
                )
                .await;
                match outcome {
                    Ok(value) => Ok::<Result<Value, String>, BoxError>(Ok(value)),
                    Err(err) => {
                        notes_assert_error_not_deadlock(&err, "notes C-07 saver");
                        match notes_error_code(&err) {
                            Some(code) => Ok(Err(code)),
                            None => Err(err),
                        }
                    }
                }
            }
        };
        let deleter = {
            let db = &db;
            let barrier = Arc::clone(&barrier);
            let page = page.clone();
            let user = acct.user;
            async move {
                let client = notes_racer_client(db, user).await?;
                barrier.wait().await;
                let operation = notes_uuid(user, 0x501);
                let outcome =
                    notes_call_delete(&client, user, &page, &operation, &"3".repeat(64)).await;
                match outcome {
                    Ok(value) => Ok::<Value, BoxError>(value),
                    Err(err) => {
                        notes_assert_error_not_deadlock(&err, "notes C-07 deleter");
                        Err(err)
                    }
                }
            }
        };
        let (save_result, delete_result) = tokio::join!(saver, deleter);
        let save = save_result?;
        let delete = delete_result?;
        assert_eq!(delete["outcome"], "deleted", "{delete:?}");
        match save {
            Ok(value) => assert_eq!(value["outcome"], "saved", "{value:?}"),
            Err(code) => assert_eq!(code, "BZ334", "save after successful delete returns BZ334"),
        }
        let remaining: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM notes_pages WHERE section_id = $1::text::uuid",
                &[&section],
            )
            .await?
            .get(0);
        assert_eq!(remaining, 0, "no orphan page or conflict copy remains");
        let audit_delete: i64 = owner
            .query_one(
                "SELECT count(*)::bigint FROM notes_audit_log \
                 WHERE actor_user_id = $1 AND action = 'page.delete'",
                &[&acct.user],
            )
            .await?
            .get(0);
        assert_eq!(audit_delete, 1, "delete audit committed");
        Ok::<(), BoxError>(())
    }
    .await;
    let mut cleanup = notes_cleanup(&owner, &acct).await;
    cleanup = settle(cleanup, cleanup_account(&owner, &acct).await);
    settle(run, cleanup).expect("notes_concurrent_save_and_delete_serialize_without_orphans");
}

#[tokio::test]
async fn notes_import_quota_and_source_dedup_are_serialized() {
    let Some(db) = Db::for_case("race-notes-e02") else {
        return;
    };
    let owner = notes_owner_session(&db).await.expect("notes owner");
    let acct = fixture::account(&owner, "race-notes-e02")
        .await
        .expect("notes account");
    let run = async {
        notes_setup_owner(&owner,&acct).await?;
        let user = acct.user;
        let a = notes_racer_client(&db,user).await?;
        let b = notes_racer_client(&db,user).await?;
        let stage = r#"SELECT notes_import_batch_create($1::bigint,
            '{"targetMode":"quick_notes","items":[{"sourceAccountKey":"account","sourceItemId":"key","content":{"type":"doc","content":[]}}]}',
            repeat('a',64),gen_random_uuid(),repeat('b',64))->>'batchId'"#;
        let args: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&user];
        let mut batches = Vec::<String>::new();
        for _ in 0..4 {
            batches.push(a.query_one(stage,args).await?.get(0));
        }
        let (left,right) = tokio::join!(a.query_one(stage,args),b.query_one(stage,args));
        let err = match (left,right) {
            (Ok(_),Err(e)) | (Err(e),Ok(_)) => e,
            _ => panic!("exactly one concurrent fifth batch must be admitted"),
        };
        assert_eq!(err.code().map(|c| c.code()),Some("BZ335"));
        let execute = "SELECT notes_import_batch_run($1::bigint,$2::text::uuid,1,50,gen_random_uuid(),repeat('c',64))->>'status'";
        let args_a: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&user,&batches[0]];
        let args_b: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&user,&batches[1]];
        let (left,right) = tokio::join!(a.query_one(execute,args_a),b.query_one(execute,args_b));
        for row in [left?,right?] { assert_eq!(row.get::<_,String>(0),"completed"); }
        let row = owner.query_one("SELECT count(*) FILTER (WHERE state='imported'), count(*) FILTER (WHERE state='duplicate') FROM notes_import_items WHERE owner_user_id = $1",args).await?;
        assert_eq!((row.get::<_,i64>(0),row.get::<_,i64>(1)),(1,1));
        Ok::<(),BoxError>(())
    }.await;
    let cleanup = notes_cleanup(&owner, &acct).await;
    let cleanup = settle(cleanup, cleanup_account(&owner, &acct).await);
    settle(run, cleanup).expect("notes import quota and dedup");
}

// Direct wrapper calls deliberately bypass the MSA's retry loop. A first
// attempt deadlock must remain visible even if a second attempt would succeed.
async fn smtp_racer(db: &Db) -> Result<Client, BoxError> {
    let (client, conn) = tokio_postgres::connect(db.worker_dsn(), tokio_postgres::NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
        .batch_execute("SET statement_timeout='30s'; SET lock_timeout='3s'")
        .await?;
    let role = client.query_one("SELECT current_user::text", &[]).await?;
    assert_eq!(role.get::<_, &str>(0), "setjoin_worker");
    Ok(client)
}

async fn submit_direct(
    client: &Client,
    sender: &Account,
    from: &str,
    recipients: &[&str],
    raw: &str,
    barrier: &Barrier,
) -> Result<tokio_postgres::Row, tokio_postgres::Error> {
    let envelope = serde_json::json!(recipients).to_string();
    let wire_id = format!("<{raw}@race.test>");
    barrier.wait().await;
    client
        .query_one(
            "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled
           FROM public.smtp_submission_send($1,$2,$3,$4,$5,'[]','[]','[]',
             $3,NULL,NULL,'body',NULL,4,false,NULL,$6::text::jsonb)",
            &[
                &sender.user,
                &sender.mailbox,
                &raw,
                &wire_id,
                &from,
                &envelope,
            ],
        )
        .await
}

async fn smtp_contention(
    sender: &Account,
    receiver: &Account,
    from: &str,
    to: &str,
    submit: &Client,
    blocker: &Client,
) -> Result<(), BoxError> {
    // Hold an actual uncommitted deletion, then the sender's cutover
    // reservation. In each case the SMTP transaction must time out cleanly.
    submit.batch_execute("SET lock_timeout='500ms'").await?;
    for deleting in [true, false] {
        blocker.batch_execute("BEGIN").await?;
        if deleting {
            let deleted = blocker
                .query_one(
                    "SELECT public.rust_admin_mailbox_delete($1,$2)",
                    &[&receiver.mailbox, &receiver.domain],
                )
                .await?;
            assert!(deleted.get::<_, bool>(0));
        } else {
            blocker
                .query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended('ews-cutover:' ||
                    domain_id::text || ':' || id::text,0))
                 FROM public.mailboxes WHERE id=$1 AND user_id=$2",
                    &[&sender.mailbox, &sender.user],
                )
                .await?;
        }
        let result = submit_direct(
            submit,
            sender,
            from,
            &[to],
            "smtp-race-blocked",
            &Barrier::new(1),
        )
        .await;
        blocker.batch_execute("ROLLBACK").await?;
        let error = result.expect_err("contended send cannot publish");
        assert_no_pg_deadlock(&error, "submission versus cutover or delete");
        assert_eq!(pg_sqlstate(&error).as_deref(), Some("55P03"), "{error:?}");
    }
    submit.batch_execute("SET lock_timeout='3s'").await?;
    Ok(())
}

async fn reciprocal_rounds(
    db: &Db,
    owner: &Client,
    accounts: &mut Vec<Account>,
) -> Result<(), BoxError> {
    let mut addresses = Vec::<String>::new();
    for name in [
        "sender-a", "sender-b", "copy-c", "copy-d", "list-e", "list-f",
    ] {
        accounts.push(fixture::account(owner, name).await?);
        let acct = accounts.last().unwrap();
        addresses.push(
            owner
                .query_one(
                    "SELECT email FROM public.mailboxes WHERE id=$1 AND user_id=$2",
                    &[&acct.mailbox, &acct.user],
                )
                .await?
                .get(0),
        );
    }
    let [a, b, c, d, e, f] = accounts.as_slice() else {
        unreachable!()
    };
    let [aa, bb, cc, dd, ee, ff] = addresses.as_slice() else {
        unreachable!()
    };
    let left = smtp_racer(db).await?;
    let right = smtp_racer(db).await?;
    let pid = async |conn: &Client| -> Result<i32, BoxError> {
        Ok(conn.query_one("SELECT pg_backend_pid()", &[]).await?.get(0))
    };
    assert_ne!(pid(&left).await?, pid(&right).await?);
    smtp_contention(a, b, aa, bb, &left, &right).await?;

    for (group, member) in [(e, b), (f, a)] {
        owner.execute(
                "WITH g AS (INSERT INTO public.distribution_groups(mailbox_id) VALUES ($1) RETURNING id)
                 INSERT INTO public.distribution_group_members(group_id,mailbox_id)
                   SELECT g.id, m.id FROM g CROSS JOIN public.mailboxes m WHERE m.id=ANY($2)",
                &[&group.mailbox, &vec![member.mailbox,c.mailbox,d.mailbox]],
            ).await?;
    }
    let boxes: Vec<_> = accounts.iter().map(|x| x.mailbox).collect();
    let barrier = Barrier::new(2);
    let mut copies = Vec::new();
    let mut events = Vec::new();
    const ROUNDS: usize = 100;
    for round in 0..ROUNDS + 2 {
        let (to_a, to_b): (Vec<&str>, Vec<&str>) = match round {
            0..ROUNDS => (vec![bb], vec![aa]),
            ROUNDS => (vec![bb, cc, dd], vec![aa, dd, cc]),
            _ => (vec![ee], vec![ff]),
        };
        let a_ref = format!("smtp-race-{}-{round}", a.mailbox);
        let b_ref = format!("smtp-race-{}-{round}", b.mailbox);
        let (x, y) = tokio::join!(
            submit_direct(&left, a, aa, &to_a, &a_ref, &barrier),
            submit_direct(&right, b, bb, &to_b, &b_ref, &barrier)
        );
        for (out, sender, recipient, raw, rcpts) in [(x, a, b, a_ref, to_a), (y, b, a, b_ref, to_b)]
        {
            if let Err(err) = &out {
                assert_no_pg_deadlock(err, &raw);
                return Err::<(), BoxError>(format!("{raw} failed before retry: {err:?}").into());
            }
            let row = out?;
            let sent: i64 = row.try_get(0)?;
            assert_eq!(row.get::<_, i64>(1), sender.user);
            assert_eq!(row.get::<_, i64>(2), sender.mailbox);
            assert!(row.get::<_, bool>(3));
            copies.push((raw.clone(), sender.mailbox, "Sent".to_owned()));
            copies.push((raw.clone(), recipient.mailbox, "Inbox".to_owned()));
            if round >= ROUNDS {
                for extra in [c, d] {
                    copies.push((raw.clone(), extra.mailbox, "Inbox".to_owned()));
                }
            }
            for (i, to) in rcpts.into_iter().enumerate() {
                events.push((
                    sender.mailbox,
                    format!("mail-sent-{sent}-{}", i + 1),
                    to.to_owned(),
                ));
            }
        }
    }
    // Compare multisets, so duplicates cannot cancel missing deliveries.
    copies.sort();
    let mut actual: Vec<(String, i64, String)> = owner
        .query(
            "SELECT m.raw_ref,m.mailbox_id,t.name FROM public.messages m
             LEFT JOIN public.tags t ON t.id=m.folder_id AND t.mailbox_id=m.mailbox_id
             WHERE m.mailbox_id=ANY($1) AND m.raw_ref LIKE 'smtp-race-%'",
            &[&boxes],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    actual.sort();
    assert_eq!(actual, copies);
    events.sort();
    let mut published: Vec<(i64, String, String)> = owner
        .query(
            "SELECT subject_mailbox_id,event_id,payload->>'to' FROM public.webhook_publications
             WHERE subject_mailbox_id=ANY($1) AND event_type='mail.sent'",
            &[&boxes],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    published.sort();
    assert_eq!(published, events);
    let queues = owner
        .query_one(
            "SELECT (SELECT count(*) FROM public.outbound_queue_hot WHERE mailbox_id=ANY($1))
                  + (SELECT count(*) FROM public.outbound_queue WHERE mailbox_id=ANY($1))",
            &[&boxes],
        )
        .await?;
    assert_eq!(queues.get::<_, i64>(0), 0);
    Ok::<(), BoxError>(())
}

#[tokio::test]
async fn smtp_reciprocal_100_rounds_without_retry() {
    use futures_util::FutureExt;
    let Some(db) = Db::for_case("smtp-reciprocal-no-retry") else {
        return;
    };
    let owner = db.connect().await.expect("fixture owner");
    let mut accounts = Vec::new();
    let outcome = std::panic::AssertUnwindSafe(reciprocal_rounds(&db, &owner, &mut accounts))
        .catch_unwind()
        .await;

    let boxes: Vec<_> = accounts.iter().map(|x| x.mailbox).collect();
    let mut cleanup = Ok(());
    cleanup = settle(
        cleanup,
        owner
            .execute(
                "DELETE FROM public.distribution_groups WHERE mailbox_id=ANY($1)",
                &[&boxes],
            )
            .await
            .map(|_| ())
            .map_err(Into::into),
    );
    for account in &accounts {
        cleanup = settle(cleanup, cleanup_account(&owner, account).await);
    }
    match outcome {
        Ok(run) => settle(run, cleanup).expect("SMTP reciprocal submissions"),
        Err(payload) => {
            cleanup.expect("cleanup after SMTP reciprocal assertion");
            std::panic::resume_unwind(payload);
        }
    }
}
