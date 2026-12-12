//! Expectations for the mounted meeting API and its scoped PostgreSQL effects.
use crate::common::{self, BoxError};
use hyper::{body::Incoming, Request, Response};
use jiff::Timestamp;
use serde_json::{json, Value};
use setjoin_conformance::check;
use tokio_postgres::Client;

pub struct Reply {
    pub body: Value,
    operation: Option<String>,
}

pub async fn reply(
    response: Response<Incoming>,
    status: u16,
    id: &str,
    language: Option<&str>,
    unknown: bool,
) -> Result<Reply, BoxError> {
    let headers = response.headers().clone();
    let actual = response.status().as_u16();
    let bytes = common::body_bytes(response).await;
    let media = match status {
        204 => None,
        400.. => Some("application/problem+json"),
        _ => Some("application/json"),
    };
    check::reply(actual, &headers, &bytes, status, media)?;
    let mut extra = vec![];
    if let Some(value) = language {
        extra.push(("content-language", value));
    }
    if status == 429 {
        extra.push(("retry-after", "1"));
    }
    let operation = if unknown {
        let op = headers
            .get("x-operation-id")
            .ok_or("missing operation id")?
            .to_str()?;
        if op.len() != 32 || !op.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("malformed operation id".into());
        }
        extra.push(("x-operation-id", op));
        Some(op.to_owned())
    } else {
        None
    };
    check::api_headers(&headers, id, &extra)?;
    let body = if status == 204 {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok(Reply { body, operation })
}

pub async fn receipt(
    c: &Client,
    reply: &Reply,
    command: &str,
    committed: bool,
) -> Result<(), BoxError> {
    let op = reply.operation.as_deref().ok_or("missing operation ID")?;
    let rows = c
        .query(
            "SELECT family,command FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
            &[&op],
        )
        .await?;
    assert_eq!(rows.len(), usize::from(committed));
    if committed {
        assert_eq!(rows[0].get::<_, String>(0), "F13");
        assert_eq!(rows[0].get::<_, String>(1), command);
    }
    Ok(())
}

pub fn api_path(path: &str) -> Result<&str, BoxError> {
    path.split('?')
        .next()
        .and_then(|p| p.strip_prefix("/api"))
        .ok_or_else(|| "missing mounted path".into())
}

pub fn unavailable(path: &str, detail: &str) -> Value {
    let mut p = check::problem(503, path, detail);
    p["type"] = json!("https://setjoin.com/errors/service-unavailable");
    p
}

pub fn unknown(path: &str) -> Value {
    check::problem(503, path, "meet command outcome unknown")
}

pub fn meet_error(path: &str, code: &str) -> Value {
    let (status, slug) = match code {
        "BZ185" => (404, "not-found"),
        "BZ186" => (403, "forbidden"),
        "BZ187" => (403, "meeting-locked"),
        "BZ188" | "BZ189" => (422, "invalid-arguments"),
        "BZ190" => (409, "conflict"),
        "BZ199" => (403, "recording-guest-exclusion"),
        "BZ200" => (409, "recording-conflict"),
        "BZ201" => (422, "breakout-invalid"),
        "BZ272" => (404, "presentation-not-found"),
        "BZ273" => (403, "presentation-forbidden"),
        "BZ274" => (409, "stale-presenter-generation"),
        "BZ275" => (409, "presentation-lifecycle"),
        "BZ276" => (422, "presentation-invalid-arguments"),
        "BZ277" => (403, "annotation-not-admitted"),
        "BZ278" => (409, "semantic-recording-conflict"),
        "BZ279" => (409, "semantic-segment-conflict"),
        "BZ280" => (409, "sjrec-package-conflict"),
        "BZ281" => (422, "semantic-export-invalid"),
        "BZ282" => (409, "local-capture-lease-conflict"),
        "BZ283" => (422, "local-capture-invalid"),
        "BZ284" => (403, "local-package-not-admitted"),
        _ => panic!("unknown meeting failure {code}"),
    };
    let mut p = check::problem(
        status,
        path,
        match status {
            403 => "forbidden",
            404 => "notFound",
            409 => "conflict",
            422 => "unprocessable",
            _ => unreachable!(),
        },
    );
    p["type"] = json!(format!("https://setjoin.com/problems/meet/{slug}"));
    p["code"] = json!(code);
    p
}

pub async fn audit_cursor(c: &Client) -> Result<i64, BoxError> {
    Ok(
        c.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0),
    )
}
pub async fn clock(c: &Client) -> Result<Timestamp, BoxError> {
    let value: String = c
        .query_one("SELECT to_jsonb(clock_timestamp())#>>'{}'", &[])
        .await?
        .get(0);
    Ok(value.parse()?)
}

pub fn timestamp(
    row: &Value,
    key: &str,
    from: Timestamp,
    until: Timestamp,
) -> Result<Value, BoxError> {
    let time = row[key]
        .as_str()
        .ok_or_else(|| format!("missing time {key}"))?
        .parse::<Timestamp>()?;
    if !(from..=until).contains(&time) {
        return Err(format!("{key} outside command window").into());
    }
    Ok(row[key].clone())
}

pub fn fresh_id(row: &Value) -> Result<i64, BoxError> {
    row["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| "expected a new row ID".into())
}
pub fn valid_room(room: &str) -> bool {
    room.len() == 36
        && room.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}
pub fn row<'a>(rows: &'a Value, key: &str, id: i64) -> Result<&'a Value, BoxError> {
    let mut matches = rows
        .as_array()
        .ok_or("expected rows")?
        .iter()
        .filter(|r| r[key] == id);
    let found = matches.next().ok_or_else(|| format!("no matching {key}"))?;
    if matches.next().is_some() {
        return Err(format!("duplicate {key}").into());
    }
    Ok(found)
}
pub fn one_added<'a>(before: &Value, after: &'a Value, table: &str) -> Result<&'a Value, BoxError> {
    let old = before[table].as_array().ok_or("missing starting rows")?;
    let new = after[table].as_array().ok_or("missing ending rows")?;
    assert_eq!(new.len(), old.len() + 1, "new {table} row");
    if let Some(id) = new[old.len()]["id"].as_i64() {
        assert!(old.iter().all(|r| r["id"] != id));
    }
    Ok(&new[old.len()])
}
pub fn append(rows: &mut Value, table: &str, value: Value) -> Result<(), BoxError> {
    rows[table]
        .as_array_mut()
        .ok_or("missing expected rows")?
        .push(value);
    Ok(())
}
pub fn participant(rows: &mut Value, meeting: i64, user: i64) -> Result<&mut Value, BoxError> {
    let mut iter = rows["meeting_participants"]
        .as_array_mut()
        .ok_or("expected participants")?
        .iter_mut()
        .filter(|p| p["meeting_id"] == meeting && p["user_id"] == user);
    let found = iter.next().ok_or("missing participant")?;
    assert!(iter.next().is_none());
    Ok(found)
}
pub fn notice(user: i64, id: i64, event: &str, payload: Value) -> Value {
    json!({"channel":format!("meet:{user}"),"payload":{"event":event,"meetingId":id,"payload":payload}})
}

pub async fn active(addr: std::net::SocketAddr) -> Result<(), BoxError> {
    let metrics = common::send(
        addr,
        Request::get("/_gateway/metrics").body(common::full(""))?,
    )
    .await;
    assert_eq!(metrics.status(), 200);
    if !setjoin_conformance::active_metrics(std::str::from_utf8(
        &common::body_bytes(metrics).await,
    )?) {
        return Err("invalid gateway metrics".into());
    }
    Ok(())
}

pub struct Features {
    pub compliance: bool,
    recording: bool,
    presentation: bool,
    captions: bool,
    breakouts: bool,
}
impl Features {
    pub async fn load(c: &Client) -> Result<Self, BoxError> {
        let keys = c
            .query(
                "SELECT key FROM feature_toggles WHERE enabled AND key IN ('feature.drive','feature.meet_recording','feature.meet_document_presentation','feature.meet_captions','feature.meet_breakouts','feature.chat_compliance')",
                &[],
            )
            .await?;
        let on = |key: &str| keys.iter().any(|r| r.get::<_, &str>(0) == key);
        Ok(Self {
            compliance: on("feature.chat_compliance"),
            recording: on("feature.drive") && on("feature.meet_recording"),
            presentation: on("feature.drive") && on("feature.meet_document_presentation"),
            captions: on("feature.meet_captions"),
            breakouts: on("feature.meet_breakouts"),
        })
    }
}

pub fn summary(m: &Value, related: bool, slug: bool) -> Value {
    let private = |key: &str| if related { m[key].clone() } else { Value::Null };
    json!({"meetingId":m["id"],"title":m["title"],"slug":if related||slug {m["slug"].clone()}else{Value::Null},"roomName":private("room_name"),
        "state":m["state"],"locked":m["locked"],"guestAllowed":m["settings"]["guestAllowed"].as_bool().unwrap_or(false),
        "scheduledStart":m["scheduled_start"],"scheduledEnd":m["scheduled_end"],"chatChannelId":private("chat_channel_id"),"calendarEventId":private("calendar_event_id"),
        "ownerUserId":private("owner_user_id"),"createdAt":m["created_at"],"endedAt":m["ended_at"],"myRole":related.then_some("host"),"recordingActive":false})
}

pub fn detail(
    m: &Value,
    related: bool,
    slug: bool,
    flags: &Features,
    rows: &Value,
    owner: &str,
) -> Result<Value, BoxError> {
    let mut value = summary(m, related, slug);
    let mut attendance = vec![];
    if related {
        let host = row(&rows["meeting_participants"], "meeting_id", fresh_id(m)?)?;
        attendance.push(json!({"identity":host["identity"],"displayName":owner,"role":"host","isGuest":false,"joinedAt":host["joined_at"],"leftAt":host["left_at"]}));
    }
    let extra = json!({"chatChannelMember":related,"recordingEnabled":flags.recording,"presentationEnabled":flags.presentation,
        "breakoutsEnabled":flags.breakouts,"captionsEnabled":flags.captions,"captionsOn":false,"breakouts":[],"myBreakoutId":null,
        "pendingJoinRequests":[],"presentation":null,"recordings":[],"attendance":attendance,"banned":[]});
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    Ok(value)
}

// The request's actual DB clock window also bounds server-generated deadlines.
#[derive(Clone, Copy)]
pub struct Window {
    pub start: Timestamp,
    pub end: Timestamp,
}
impl Window {
    pub fn time(&self, row: &Value, key: &str) -> Result<Value, BoxError> {
        timestamp(row, key, self.start, self.end)
    }
    pub fn deadline(&self, row: &Value, key: &str, seconds: i64) -> Result<Value, BoxError> {
        let delta = std::time::Duration::from_secs(seconds.try_into()?);
        timestamp(
            row,
            key,
            self.start.checked_add(delta)?,
            self.end.checked_add(delta)?,
        )
    }
}

pub fn expected_row<'a>(
    state: &'a mut Value,
    table: &str,
    id: i64,
) -> Result<&'a mut Value, BoxError> {
    Ok(check::row_mut(&mut state[table], "id", &json!(id))?)
}

pub fn room_call(method: &str, room: &str, identity: Option<&str>) -> Value {
    let (grant, body) = match method {
        "CreateRoom" => {
            let (empty, departure) = if identity.is_some() {
                (86400, 86400)
            } else {
                (300, 20)
            };
            (
                json!({"roomCreate":true}),
                json!({"name":room,"emptyTimeout":empty,"departureTimeout":departure}),
            )
        }
        "RemoveParticipant" => (
            json!({"roomAdmin":true,"room":room}),
            json!({"room":room,"identity":identity.unwrap()}),
        ),
        "DeleteRoom" => (json!({"roomAdmin":true,"room":room}), json!({"room":room})),
        _ => unreachable!("unknown SFU call"),
    };
    json!({"service":"livekit.RoomService","method":method,"grant":grant,"body":body})
}

pub fn stop_egress(egress: &str) -> Value {
    json!({"service":"livekit.Egress","method":"StopEgress","grant":{"roomRecord":true},"body":{"egressId":egress}})
}

pub async fn empty_webhook(resp: Response<Incoming>, request_id: &str) -> Result<Reply, BoxError> {
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let bytes = common::body_bytes(resp).await;
    check::reply(status, &headers, &bytes, 200, None)?;
    check::api_headers(&headers, request_id, &[])?;
    assert!(bytes.is_empty());
    Ok(Reply {
        body: Value::Null,
        operation: None,
    })
}

#[test]
fn response_contract_rejects_unrelated_ids_and_unexpected_events() {
    let rows = json!([{"id":17,"state":"active"},{"id":28,"state":"ended"}]);
    assert!(row(&rows, "id", 42).is_err());
    assert!(row(&json!([{"id":1},{"id":1}]), "id", 1).is_err());
    let first = notice(4, 1, "meeting_state", json!({"state":"ended"}));
    let second = notice(5, 1, "meeting_state", json!({"state":"ended"}));
    for bad in [
        json!([second]),
        json!([second, first]),
        json!([first, second, first]),
    ] {
        assert!(check::same("push", &json!([first, second]), &bad).is_err());
    }
    let mut p = meet_error("/meet/1", "BZ185");
    let mut wrong = p.clone();
    wrong["code"] = json!("BZ186");
    assert!(check::same("problem", &p, &wrong).is_err());
    p.as_object_mut().unwrap().remove("code");
    assert!(check::same("problem", &p, &wrong).is_err());
}

pub fn custom_problem(status: u16, path: &str, detail: &str, slug: &str, code: &str) -> Value {
    let mut p = check::problem(status, path, detail);
    p["type"] = json!(format!("https://setjoin.com/problems/meet/{slug}"));
    p["code"] = json!(code);
    p
}

impl Window {
    pub fn second(&self, object: &Value, key: &str) -> Result<Value, BoxError> {
        let raw = object[key].as_str().ok_or("missing clock value")?;
        if raw.len() != 20 || !raw.ends_with('Z') {
            return Err("expected UTC timestamp with second precision".into());
        }
        let time = raw.parse::<Timestamp>()?;
        if !(self.start.as_second()..=self.end.as_second()).contains(&time.as_second()) {
            return Err("timestamp outside request".into());
        }
        Ok(json!(raw))
    }
}
