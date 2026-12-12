//! Check actual notices, session eviction calls and transition state together.
use super::{BoxError, Case, Client, Ids, Lk};
use serde_json::{json, Value};

fn transition_id(n: usize) -> String {
    format!("bbbbbbbb-0000-4000-8000-{n:012}")
}

fn kick(target: &str) -> String {
    format!("/twirp/livekit.RoomService/RemoveParticipant:{target}:auth=true")
}

pub(super) async fn check(
    db: &Client,
    case: &Case,
    ids: &Ids,
    after: bool,
    calls: &[String],
    notices: &[Value],
) -> Result<(), BoxError> {
    let evictions = case.label.starts_with("session-evictions-");
    let notices_only = case.label == "notice-and-sessions-settle";
    let wrong_phase = case.label == "no-targets-and-wrong-phase";
    let malformed = case.label == "livekit-bad-target";
    let unavailable = matches!(case.lk, Lk::Unavailable | Lk::Unset);
    let failed = after && !wrong_phase && !notices_only && (malformed || unavailable);
    let mut expected_calls = Vec::new();
    let mut expected_notices = Vec::new();
    let mut expected_events = Vec::new();
    let mut expected_effects = Vec::new();
    let mut targets = Vec::new();
    let mut states = Vec::new();
    if evictions {
        expected_calls = check_intents(db, case, ids, after).await?;
    } else {
        let intents = db
            .query(
                "SELECT id FROM identity_session_eviction_intents WHERE reason='gofree-ajw'",
                &[],
            )
            .await?;
        assert!(intents.is_empty());
        if notices_only {
            states.extend([
                (
                    1,
                    if after {
                        "completed"
                    } else {
                        "effects_pending"
                    },
                ),
                (2, if after { "rolled_back" } else { "rolling_back" }),
                (3, "completed"),
                (4, "effects_pending"),
            ]);
            expected_effects.extend([
                (1, "auth_sessions", after),
                (1, "subscriber_notice", after),
                (2, "rollback_auth_sessions", after),
                (2, "rollback_subscriber_notice", after),
                (3, "subscriber_notice", after),
                (4, "auth_sessions", false),
            ]);
            if after {
                for (n, state) in [
                    (1, "committed"),
                    (2, "rollback_committed"),
                    (3, "committed"),
                ] {
                    expected_notices.push(json!({"transitionId":transition_id(n),"state":state}));
                }
                expected_events
                    .extend([(1, "transition_completed"), (2, "transition_rolled_back")]);
            }
        } else {
            let n = if malformed { 2 } else { 1 };
            let state = if failed {
                "failed_recoverable"
            } else if after {
                "completed"
            } else {
                "effects_pending"
            };
            states.push((n, state));
            expected_effects.push((n, "livekit_sessions", after));
            if wrong_phase {
                states.push((2, "effects_pending"));
                expected_effects.push((2, "rollback_auth_sessions", false));
            } else if malformed {
                targets.push((n, "bad-target-without-separator"));
            } else {
                targets.extend([(n, "room-a|u:1"), (n, "room-b|u:2")]);
                if after && case.lk != Lk::Unset {
                    expected_calls.push(kick("room-a|u:1"));
                    if !failed {
                        expected_calls.push(kick("room-b|u:2"));
                    }
                }
            }
            if after {
                expected_events.push((
                    n,
                    if failed {
                        "transition_failed"
                    } else {
                        "transition_completed"
                    },
                ));
            }
        }
    }
    assert_eq!(calls, expected_calls);
    let ordered = |values: &[Value]| {
        let mut sorted = values.to_vec();
        sorted.sort_by_key(|entry| entry["transitionId"].as_str().unwrap().to_owned());
        sorted
    };
    assert_eq!(ordered(notices), expected_notices);

    let rows=db.query("SELECT id::text,user_id,state,failure_code FROM identity_transitions WHERE id::text LIKE 'bbbbbbbb-0000-4000-8000-%' ORDER BY id",&[]).await?;
    assert_eq!(rows.len(), states.len());
    for (row, (n, state)) in rows.iter().zip(states) {
        assert_eq!(row.get::<_, &str>(0), transition_id(n));
        assert_eq!(row.get::<_, i64>(1), ids.person);
        assert_eq!(row.get::<_, &str>(2), state);
        assert_eq!(
            row.get::<_, Option<&str>>(3),
            failed.then_some("effect_failed")
        );
    }
    let effects=db.query("SELECT transition_id::text,effect_kind,state,attempt_count,last_error_code,worker_id IS NULL,completed_at IS NOT NULL FROM identity_transition_effects WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%' ORDER BY transition_id,effect_kind",&[]).await?;
    let steps=db.query("SELECT transition_id::text,stage,state,attempt_count,error_code FROM identity_transition_steps WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%' ORDER BY transition_id,stage",&[]).await?;
    assert_eq!(effects.len(), expected_effects.len());
    assert_eq!(steps.len(), expected_effects.len());
    for ((effect, step), (n, kind, attempted)) in effects.iter().zip(&steps).zip(expected_effects) {
        for (row, precompleted) in [(effect, n == 4), (step, false)] {
            assert_eq!(row.get::<_, &str>(0), transition_id(n));
            assert_eq!(row.get::<_, &str>(1), kind);
            let state = if failed {
                "failed"
            } else if precompleted || attempted {
                "completed"
            } else {
                "pending"
            };
            assert_eq!(row.get::<_, &str>(2), state);
            assert_eq!(row.get::<_, i32>(3), i32::from(attempted));
            assert_eq!(
                row.get::<_, Option<&str>>(4),
                failed.then_some("effect_failed")
            );
        }
        assert!(effect.get::<_, bool>(5));
        assert_eq!(effect.get::<_, bool>(6), n == 4 || (attempted && !failed));
    }
    let rows=db.query("SELECT transition_id::text,effect_kind,target_key,completed_at IS NOT NULL,last_error FROM identity_transition_effect_targets WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%' ORDER BY transition_id,effect_kind,target_key",&[]).await?;
    assert_eq!(rows.len(), targets.len());
    for (row, (n, target)) in rows.iter().zip(targets) {
        assert_eq!(row.get::<_, &str>(0), transition_id(n));
        assert_eq!(row.get::<_, &str>(1), "livekit_sessions");
        assert_eq!(row.get::<_, &str>(2), target);
        assert_eq!(row.get::<_, bool>(3), after && !failed);
        assert_eq!(row.get::<_, Option<&str>>(4), None);
    }
    let events=db.query("SELECT transition_id::text,action,reason FROM identity_link_events WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%' ORDER BY id",&[]).await?;
    assert_eq!(events.len(), expected_events.len());
    for (row, (n, action)) in events.iter().zip(expected_events) {
        assert_eq!(row.get::<_, &str>(0), transition_id(n));
        assert_eq!(row.get::<_, &str>(1), action);
        assert_eq!(
            row.get::<_, &str>(2),
            if failed {
                "identity transition effect failed"
            } else {
                "identity transition effects converged"
            }
        );
    }
    Ok(())
}

async fn check_intents(
    db: &Client,
    case: &Case,
    ids: &Ids,
    after: bool,
) -> Result<Vec<String>, BoxError> {
    let mut expected_calls = Vec::new();
    let error = match case.lk {
        Lk::Unset => Some("LiveKit is not configured"),
        Lk::Unavailable => Some("twirp error unavailable: SFU unavailable"),
        Lk::Missing | Lk::Ok => None,
    };
    let intents = db
        .query(
            "SELECT user_id,identity,room_name,attempt_count,completed_at IS NOT NULL,
        last_error,next_attempt_at='infinity',last_attempt_at IS NOT NULL,
        CASE WHEN next_attempt_at<>'infinity' AND last_attempt_at IS NOT NULL THEN
            floor(extract(epoch FROM next_attempt_at-last_attempt_at)+0.01)::int END
        FROM identity_session_eviction_intents WHERE reason='gofree-ajw' ORDER BY id",
            &[],
        )
        .await?;
    // Successful requests continue until the original retry horizon. Failed
    // requests eventually reach the maximum backoff and then stop entirely.
    let expected = if error.is_none() {
        vec![
            (ids.t[0], 0, Some(0)),
            (ids.t[1], 0, Some(5)),
            (ids.t[2], 2, Some(0)),
        ]
    } else {
        vec![
            (ids.t[0], 0, Some(5)),
            (ids.t[1], 2, Some(15)),
            (ids.t[2], 19, Some(60)),
            (ids.act, 59, None),
        ]
    };
    assert_eq!(intents.len(), expected.len());
    for (row, (user, prior, delay)) in intents.iter().zip(expected) {
        let room = format!("room-{user}");
        let identity = format!("u:{user}");
        if after && case.lk != Lk::Unset {
            expected_calls.push(kick(&format!("{room}|{identity}")));
        }
        assert_eq!(row.get::<_, i64>(0), user);
        assert_eq!(row.get::<_, &str>(1), identity);
        assert_eq!(row.get::<_, &str>(2), room);
        assert_eq!(row.get::<_, i32>(3), prior + i32::from(after));
        assert_eq!(row.get::<_, bool>(4), after && delay == Some(0));
        assert_eq!(
            row.get::<_, Option<&str>>(5),
            if after { error } else { None }
        );
        assert_eq!(row.get::<_, bool>(6), after && delay.is_none());
        assert_eq!(row.get::<_, bool>(7), after);
        assert_eq!(
            row.get::<_, Option<i32>>(8),
            if after { delay } else { None }
        );
    }
    Ok(expected_calls)
}
