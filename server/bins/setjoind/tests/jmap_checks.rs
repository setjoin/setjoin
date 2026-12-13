//! JMAP public wire contract, shared by host tests.
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::BoxError};
use tokio_postgres::Client;
pub mod push;

/// The session is sampled before dispatch, even if the request changes it.
pub async fn session(owner: &Client, user: i64, mailbox: i64) -> Result<String, BoxError> {
    let row = owner
        .query_one(
            "SELECT concat_ws('-', m.jmap_email_state, m.jmap_mailbox_state,
            m.jmap_thread_state, m.jmap_tag_state,
            coalesce((SELECT max(jmap_state) FROM calendars WHERE mailbox_id=m.id),0),
            coalesce((SELECT max(jmap_state) FROM addressbooks WHERE mailbox_id=m.id),0),
            coalesce((SELECT max(jmap_state) FROM tasks WHERE mailbox_id=m.id),0),
            floor(extract(epoch FROM u.updated_at))::int8)
         FROM mailboxes m JOIN users u ON m.user_id=u.id
         WHERE m.id=$1 AND u.id=$2 AND m.is_primary",
            &[&mailbox, &user],
        )
        .await?;
    Ok(row.try_get(0)?)
}

pub fn problem(kind: &str, status: u16, detail: &str) -> Value {
    let mut value = json!({"type":format!("urn:ietf:params:jmap:error:{kind}"),"status":status});
    if !detail.is_empty() {
        value["detail"] = json!(detail);
    }
    value
}

/// RFC 8620 §3.6.1 requires the name of the specific request limit.
pub fn limit(name: &str, detail: &str) -> Value {
    let mut value = problem("limit", 400, detail);
    value["limit"] = json!(name);
    value
}

/// The reply must contain exactly the expected tuples, including caller-chosen
/// IDs, in request order. A frame also carries the outer correlation ID.
pub fn answer(
    session: &str,
    request_id: Option<&str>,
    calls: Value,
    created: Option<Value>,
) -> Value {
    let mut value = json!({"sessionState":session,"methodResponses":calls});
    if let Some(id) = request_id {
        value["@type"] = json!("Response");
        if !id.is_empty() {
            value["requestId"] = json!(id);
        }
    }
    if let Some(ids) = created {
        value["createdIds"] = ids;
    }
    value
}

/// JSON, raw downloads and generated ZIPs use the shared HTTP/1.1
/// 2 KiB framing contract. Ranged S3 downloads declare a fixed length.
pub fn framed(
    actual: u16,
    h: &hyper::HeaderMap,
    bytes: &[u8],
    status: u16,
    media: &str,
    request_id: &str,
    extra: &[(&str, &str)],
) -> Result<(), BoxError> {
    if bytes.len() <= 2048 {
        check::reply(actual, h, bytes, status, Some(media))?;
        check::api_headers(h, request_id, extra)?;
    } else {
        if actual != status {
            return Err(format!("expected HTTP {status}, got {}", actual).into());
        }
        check::header(h, "content-type", Some(media))?;
        check::header(h, "content-length", None)?;
        let mut headers = extra.to_vec();
        headers.push(("transfer-encoding", "chunked"));
        check::api_headers(h, request_id, &headers)?;
    }
    Ok(())
}

#[test]
fn websocket_replies_preserve_the_request_and_session() {
    let calls = json!([["Calendar/get",{"list":[]},"a"],["Calendar/get",{"list":[]},"b"]]);
    let wanted = answer("3-7", Some("req"), calls.clone(), None);
    let observed =
        json!({"@type":"Response","requestId":"req","sessionState":"3-7","methodResponses":calls});
    check::same("ws", &wanted, &observed).unwrap();
    for (field, wrong) in [
        ("requestId", json!("other")),
        ("sessionState", json!("3-8")),
        ("methodResponses", json!([calls[1], calls[0]])),
        ("methodResponses", json!([calls[0]])),
        (
            "methodResponses",
            json!([["Calendar/get", {}, "a"], calls[1]]),
        ),
        ("createdIds", json!({})),
    ] {
        let mut bad = observed.clone();
        bad[field] = wrong;
        assert!(check::same("ws", &wanted, &bad).is_err(), "{field}");
    }
}
