//! Public JMAP contracts from ARCH-032 and RFC 8620.
use setjoin_jmap::sync_hub::{MailboxDataTypes, ScopeKey, ScopeKind, WakeupMailbox};

#[test]
fn narrowed_scope_keeps_only_the_shared_calendar_in_both_transports() {
    // ARCH-032 revocation reconciles already queued events, including a client alias.
    let pending = WakeupMailbox::new();
    let key = ScopeKey {
        kind: ScopeKind::Mailbox,
        id: 42,
    };
    pending.push(key, "042", 87, &["Email".into(), "CalendarEvent".into()]);
    pending.push(key, "042", 88, &["Contact".into(), "CalendarEvent".into()]);
    pending.retain_data_types(key, MailboxDataTypes::CALENDAR_ONLY);

    let event = pending.take_one().expect("one coalesced calendar event");
    let frame = serde_json::json!({
        "scopeKind": "mailbox", "scopeId": "042", "seq": 0, "dataTypes": ["CalendarEvent"]
    });
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&event.to_ws_frame()).unwrap(),
        serde_json::json!({"@type": "SyncWakeup", "event": frame})
    );
    assert_eq!(
        event.to_sse_frame(),
        format!("event: sync_wakeup\ndata: {frame}\n\n")
    );
    assert!(pending.take_one().is_none());
}

#[test]
fn batch_keeps_correlated_creation_ids_and_wire_precision() {
    // RFC 8620 section 3.4 and RFC 8887 section 4.2. A failed invocation
    // must not erase creation references from the other calls.
    use serde_json::{json, Value};
    use setjoin_jmap::http::ws_request::{response, Call};
    let calls: Vec<Call> = serde_json::from_value(json!([
        ["Mailbox/set", {"created":{"inbox":{"id":"42"}}}, "m<&>"],
        ["error", {"type":"invalidResultReference"}, "bad"],
        ["Email/set", {"created":{"draft":{"id":"901"}}}, "e"],
        ["Core/echo", {"seq":9_007_199_254_740_993_u64}, "echo"]
    ]))
    .unwrap();
    let reply: Value = serde_json::from_str(&response("s", &calls, Some("req"))).unwrap();
    assert_eq!(
        reply,
        json!({
            "@type":"Response", "sessionState":"s", "requestId":"req",
            "createdIds":{"inbox":"42", "draft":"901"},
            "methodResponses":[
                ["Mailbox/set", {"created":{"inbox":{"id":"42"}}}, "m<&>"],
                ["error", {"type":"invalidResultReference"}, "bad"],
                ["Email/set", {"created":{"draft":{"id":"901"}}}, "e"],
                ["Core/echo", {"seq":9_007_199_254_740_993_u64}, "echo"]
            ]
        })
    );
}

use setjoin_authz::policy_gate::BoxFuture;
use setjoin_contracts::ids::ActorId;
use setjoin_jmap::blob::Blob;
use setjoin_jmap::http::blob::{classify, response_call, OwnedBlobs};
use std::collections::BTreeMap;

struct BlobDirectory;

impl OwnedBlobs for BlobDirectory {
    fn owned<'a>(
        &'a self,
        actor: ActorId,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<BTreeMap<String, Blob>, ()>> {
        Box::pin(async move {
            let id = match actor.get() {
                19 => "mine",
                77 => "theirs",
                _ => return Err(()),
            };
            Ok(ids
                .iter()
                .filter(|key| key.as_str() == id)
                .map(|key| {
                    (
                        key.clone(),
                        Blob {
                            size: 4,
                            content_type: "text/plain".into(),
                        },
                    )
                })
                .collect())
        })
    }
}

#[tokio::test]
async fn blob_copy_echoes_accounts_but_reads_only_the_verified_actor() {
    // R1. Blob/copy in the recorded contract does not mutate either mailbox.
    let request = classify(
        br#"{"using":["urn:ietf:params:jmap:blob"],"methodCalls":[
        ["Blob/copy",{"fromAccountId":"77","toAccountId":"92","ids":["mine","theirs"]},"c"]
    ]}"#,
    )
    .unwrap();
    let (name, body) = response_call(&BlobDirectory, ActorId::new(19).unwrap(), &request).await;
    assert_eq!(name, "Blob/copy");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "fromAccountId":"77","toAccountId":"92",
            "list":[{"id":"mine","blobId":"mine","type":"application/octet-stream"}],
            "notCopied":[{"id":"theirs","type":"blobNotFound","description":"blob not found"}]
        })
    );
}
