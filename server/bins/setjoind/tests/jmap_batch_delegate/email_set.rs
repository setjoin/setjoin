//! Item failures can share a response with successful edits. A stale method
//! must leave the previous method's state and changes intact.
use super::*;
use crate::jmap_mail::{self as mail, Seen};

wave1_case!(partial_updates_and_stale_replay_keep_call_order, |e| {
    let account = e.a.mailbox.to_string();
    let changed = e.a.two_labels.to_string();
    let rejected = e.a.inbox_only.to_string();
    let mut scope = mail::push_scope(&[&e.a, &e.b]);
    scope.mailbox(&["scheduled_actions"]);
    let channels = mail::channels(&e.a, &e.b);
    let mismatch = wire::problem(
        "stateMismatch",
        400,
        "ifInState does not match current state",
    );
    let invalid_id = json!({"type":"invalidArguments","description":"invalid message id"});
    for websocket in [false, true] {
        let before = fixture::snapshot(&e.owner, e.a.mailbox).await.unwrap();
        let old = before.email_state.to_string();
        let seen = !before.is_read[&e.a.two_labels];
        let partial = json!(["Email/set", {"accountId":account,"ifInState":old,"update":{
            changed.clone():{"keywords/$seen":seen},
            rejected.clone():{"keywords/$flagged":"later"},
            "local-item":{"keywords/$seen":true},
            "9223372036854775808":{"keywords/$seen":false},
            "9223372036854775807":{"keywords/$seen":false},
            "0":{"keywords/$seen":true},
            "-1":{"keywords/$seen":true},
            "local-snooze":{"snoozeUntil":"2030-03-04T01:00:00Z"}
        }}, "z-partial"]);
        let calls = json!([
            ["Email/set", {"accountId":account,"ifInState":format!("0{old}"),
                "update":{"local-item":{"keywords/$seen":false}}}, "opaque"],
            partial,
            ["Email/set", {"accountId":account,"ifInState":old,"update":{
                changed.clone():{"keywords/$seen":!seen},
                rejected.clone():{"keywords/$flagged":true},
                "local-item":{"keywords/$seen":false}
            }}, "a-conflict"],
            ["Email/changes", {"accountId":account,"sinceState":old}, "m-delta"]
        ]);
        let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
        let replies = method_responses(&e, websocket, calls).await;
        let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
        let mut result = mail::seen(&mut effects, &e.a, e.a.two_labels, Seen::Set(seen)).unwrap();
        result["notUpdated"] = json!({
            rejected.clone():{"type":"invalidPatch",
                "description":"Invalid keyword patch value for keywords/$flagged"},
            "local-item":invalid_id,
            "9223372036854775808":invalid_id,
            "9223372036854775807":{"type":"notFound"},
            "0":{"type":"notFound"},
            "-1":{"type":"notFound"},
            "local-snooze":invalid_id
        });
        let current = &result["newState"];
        let changes = json!({"accountId":account,"oldState":old,"newState":current,
            "hasMoreChanges":false,"created":[],"updated":[changed],"destroyed":[]});
        assert_eq!(
            replies,
            [
                json!(["error", mismatch, "opaque"]),
                json!(["Email/set", result, "z-partial"]),
                json!(["error", mismatch, "a-conflict"]),
                json!(["Email/changes", changes, "m-delta"])
            ]
        );
        effects.verify().unwrap();

        // Reconnect and replay the original mixed call. Only the all-invalid
        // call at the current state may write an audit, with no journal or push.
        let calls = json!([
            partial,
            ["Email/set", {"accountId":account,"ifInState":current,"update":{
                "local-item":{"keywords/$flagged":true},
                "9223372036854775808":{"keywords/$seen":true}
            }}, "all-invalid"]
        ]);
        let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
        let replies = method_responses(&e, websocket, calls).await;
        let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
        mail::audit(&e.a, &mut effects, "email_set").unwrap();
        let all_invalid = json!({"accountId":account,"oldState":current,"newState":current,
            "updated":{},"notUpdated":{"local-item":invalid_id,"9223372036854775808":invalid_id}});
        assert_eq!(
            replies,
            [
                json!(["error", mismatch, "z-partial"]),
                json!(["Email/set", all_invalid, "all-invalid"])
            ]
        );
        effects.verify().unwrap();
    }
});
