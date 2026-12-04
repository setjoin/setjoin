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

        let run_send_limit = |idx: u32, use_smtp_wrapper: bool| {
            let db = &db;
            let barrier = Arc::clone(&barrier_send);
            let sender_user = sender.user;
            let sender_mb = sender.mailbox;
            let from_addr = sender_email.clone();
            async move {
                let client = db.connect().await?;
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
                        let id: Option<i64> = rows
                            .into_iter()
                            .next()
                            .ok_or_else(|| format!("missing {label} row"))?
                            .get(0);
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
