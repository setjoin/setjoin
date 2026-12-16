//! Verify signed requests and their persisted delivery attempts as one operation.
use crate::common::webhook_receiver::{self as hooks, Seen};
use crate::common::BoxError;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub struct Event {
    pub id: Option<String>,
    pub source: &'static str,
    pub kind: &'static str,
    pub data: Value,
    pub paths: &'static [&'static str],
}

/// Delivery tasks may complete in any order. Group by the actual event ID to
/// prove one fanout per producer event, including repeated identical payloads.
pub async fn check(
    owner: &tokio_postgres::Client,
    seen: &Seen,
    mut events: Vec<Event>,
) -> Result<(), BoxError> {
    let mut attempts = BTreeMap::<String, Vec<_>>::new();
    let rows=owner.query(
        "SELECT d.event_id, d.event_type, split_part(s.url,'/',4), d.request_body::text, d.error_message,
           d.status='success' AND d.attempt=1 AND d.response_code=200 AND d.completed_at IS NOT NULL
              AND d.lease_owner IS NULL AND d.lease_expires_at IS NULL
         FROM webhook_deliveries d JOIN webhook_subscriptions s ON s.id=d.subscription_id", &[]).await?;
    for row in rows {
        assert!(
            row.get::<_, bool>(5),
            "successful delivery must be terminal on its first attempt"
        );
        attempts.entry(row.get(0)).or_default().push(row);
    }
    assert_eq!(attempts.len(), events.len(), "one event ID per publication");
    let mut requests = seen.lock().unwrap().clone();
    for (id, rows) in attempts {
        let raw = rows[0].get::<_, &str>(3);
        let body: Value = serde_json::from_str(raw)?;
        let time = body["time"].as_str().ok_or("missing CloudEvent time")?;
        time.parse::<jiff::Timestamp>()?;
        let index = events
            .iter()
            .position(|event| {
                event.source == body["source"]
                    && event.kind == body["type"]
                    && event.data == body["data"]
                    && event.id.as_ref().is_none_or(|want| want == &id)
            })
            .ok_or_else(|| format!("unexpected publication {body}"))?;
        let event = events.swap_remove(index);
        let mut envelope = json!({"specversion":"1.0","id":id,"time":time,"source":event.source,
                                 "type":event.kind,"data":event.data});
        let (wire, error) = if event.id.is_some() {
            if matches!(
                event.source,
                "mailserver/lifecycle" | "urn:setjoin:mailwork"
            ) {
                envelope["datacontenttype"] = json!("application/json");
            }
            // The outbox worker signs the stored JSONB body as-is.
            (hooks::mask_volatile(raw), None)
        } else {
            let suffix = id.strip_prefix("evt_").ok_or("missing event prefix")?;
            assert_eq!(suffix.len(), 13);
            assert!(suffix
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
            envelope["datacontenttype"] = json!("application/json");
            // The synchronous dispatcher signs the compact CloudEvents form.
            let wire = format!(
                r#"{{"specversion":"1.0","id":"<id>","source":"{}","type":"{}","time":"<time>","datacontenttype":"application/json","data":{}}}"#,
                event.source, event.kind, event.data
            );
            (wire, Some(""))
        };
        assert_eq!(body, envelope);
        let mut paths = event.paths.to_vec();
        for row in &rows {
            assert_eq!(row.get::<_, &str>(1), event.kind);
            assert_eq!(
                row.get::<_, &str>(3),
                raw,
                "payload must be stable across subscribers"
            );
            assert_eq!(row.get::<_, Option<&str>>(4), error);
            let path = format!("/{}", row.get::<_, &str>(2));
            let index = paths
                .iter()
                .position(|p| **p == path)
                .ok_or_else(|| format!("unexpected subscriber {path}"))?;
            paths.swap_remove(index);
            let expected = json!({"method":"POST","path":path,"signature":"<valid>","content_type":"application/json","body":wire});
            let idx = requests
                .iter()
                .position(|r| r == &expected)
                .ok_or_else(|| format!("missing signed delivery to {path} for {id}"))?;
            requests.swap_remove(idx);
        }
        assert!(paths.is_empty(), "missing deliveries {paths:?}");
    }
    assert!(requests.is_empty(), "unexpected calls after fanout");
    Ok(())
}
