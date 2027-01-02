//! Room controls, guest lobby, breakouts and signed event delivery.
use crate::common;
use crate::meet_checks::*;
use crate::meet_fixture::{audit_rows, cleanup, events, ledger, snapshot, token};
use crate::peripherals;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use peripherals::{decode_tokens, Fake, KEY, SECRET};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};

macro_rules! cases {
    ($($name:ident = $route:literal, $case:literal;)*) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($route, $case).await
        }
    )*};
}
cases! {
    join_success = "join", "success";
    join_foreign = "join", "foreign";
    join_invalid = "join", "invalid";
    join_missing = "join", "missing";
    join_locked = "join", "locked";
    join_banned = "join", "banned";
    join_ended = "join", "ended";
    join_redirect = "join", "redirect";
    join_repeat = "join", "repeat";
    join_livekit_fail = "join", "livekit_fail";
    join_no_asr = "join", "no_asr";
    join_disabled = "join", "disabled";
    join_unconfigured = "join", "unconfigured";
    kick_success = "kick", "success";
    kick_foreign = "kick", "foreign";
    kick_invalid = "kick", "invalid";
    kick_bad_body = "kick", "bad_body";
    kick_missing = "kick", "missing";
    kick_breakout = "kick", "breakout";
    kick_repeat = "kick", "repeat";
    kick_livekit_fail = "kick", "livekit_fail";
    kick_commit_before = "kick", "commit_before";
    kick_commit_after = "kick", "commit_after";
    end_success = "end", "success";
    end_foreign = "end", "foreign";
    end_invalid = "end", "invalid";
    end_repeat = "end", "repeat";
    end_recording = "end", "recording";
    end_breakouts = "end", "breakouts";
    end_livekit_fail = "end", "livekit_fail";
    knock_success = "knock", "success";
    knock_foreign = "knock", "foreign";
    knock_invalid = "knock", "invalid";
    knock_missing = "knock", "missing";
    knock_repeat = "knock", "repeat";
    decide_deny = "decide", "deny";
    decide_success = "decide", "success";
    decide_foreign = "decide", "foreign";
    decide_invalid = "decide", "invalid";
    decide_repeat = "decide", "repeat";
    decide_bad_action = "decide", "bad_action";
    decide_bad_request = "decide", "bad_request";
    decide_missing = "decide", "missing";
    bo_open_success = "bo_open", "success";
    bo_open_foreign = "bo_open", "foreign";
    bo_open_invalid = "bo_open", "invalid";
    bo_open_zero = "bo_open", "zero";
    bo_open_repeat = "bo_open", "repeat";
    bo_open_disabled = "bo_open", "disabled";
    bo_assign_success = "bo_assign", "success";
    bo_assign_foreign = "bo_assign", "foreign";
    bo_assign_invalid = "bo_assign", "invalid";
    bo_assign_unknown = "bo_assign", "unknown";
    bo_assign_main = "bo_assign", "main";
    bo_assign_repeat = "bo_assign", "repeat";
    bo_assign_livekit_fail = "bo_assign", "livekit_fail";
    bo_close_success = "bo_close", "success";
    bo_close_foreign = "bo_close", "foreign";
    bo_close_invalid = "bo_close", "invalid";
    bo_close_repeat = "bo_close", "repeat";
    bo_close_livekit_fail = "bo_close", "livekit_fail";
    bo_join_success = "bo_join", "success";
    bo_join_foreign = "bo_join", "foreign";
    bo_join_invalid = "bo_join", "invalid";
    bo_join_repeat = "bo_join", "repeat";
    bo_join_livekit_fail = "bo_join", "livekit_fail";
    pub_create_success = "pub_create", "success";
    pub_create_foreign = "pub_create", "foreign";
    pub_create_invalid = "pub_create", "invalid";
    pub_create_trailing = "pub_create", "trailing";
    pub_create_oversize = "pub_create", "oversize";
    pub_create_repeat = "pub_create", "repeat";
    pub_create_not_allowed = "pub_create", "not_allowed";
    pub_create_guest_off = "pub_create", "guest_off";
    pub_create_disabled = "pub_create", "disabled";
    pub_poll_success = "pub_poll", "success";
    pub_poll_pending = "pub_poll", "pending";
    pub_poll_denied = "pub_poll", "denied";
    pub_poll_foreign = "pub_poll", "foreign";
    pub_poll_invalid = "pub_poll", "invalid";
    pub_poll_disabled = "pub_poll", "disabled";
    pub_poll_repeat = "pub_poll", "repeat";
    webhook_success = "webhook", "success";
    webhook_foreign = "webhook", "foreign";
    webhook_invalid = "webhook", "invalid";
    webhook_no_auth = "webhook", "no_auth";
    webhook_bad_digest = "webhook", "bad_digest";
    webhook_expired = "webhook", "expired";
    webhook_unknown_event = "webhook", "unknown_event";
    webhook_non_uuid = "webhook", "non_uuid";
    webhook_oversize = "webhook", "oversize";
    webhook_left = "webhook", "left";
    webhook_egress_ended = "webhook", "egress_ended";
    webhook_egress_failed = "webhook", "egress_failed";
    webhook_egress_no_info = "webhook", "egress_no_info";
    webhook_repeat = "webhook", "repeat";
}
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn route_spec(route: &str) -> (&'static str, &'static str) {
    match route {
        "join" => ("POST", "/meet/{id}/join"),
        "kick" => ("POST", "/meet/{id}/kick"),
        "end" => ("POST", "/meet/{id}/end"),
        "knock" => ("POST", "/meet/{id}/knock"),
        "decide" => ("POST", "/meet/{id}/requests/{reqId}"),
        "bo_open" => ("POST", "/meet/{id}/breakouts"),
        "bo_assign" => ("POST", "/meet/{id}/breakouts/assign"),
        "bo_close" => ("POST", "/meet/{id}/breakouts/close"),
        "bo_join" => ("POST", "/meet/{id}/breakouts/join"),
        "pub_create" => ("POST", "/public/meet/{slug}/join-request"),
        "pub_poll" => ("GET", "/public/meet/{slug}/join-request/{id}"),
        "webhook" => ("POST", "/meet/webhook"),
        _ => unreachable!("unknown meet route"),
    }
}

fn expected_status(route: &str, case: &str) -> u16 {
    match (route, case) {
        (_, "disabled") => 404,
        (_, "unconfigured") => 503,
        (_, "commit_before" | "commit_after") => 503,
        (_, "livekit_fail") => 502,
        ("join", "success" | "foreign" | "redirect" | "no_asr" | "repeat") => 200,
        ("join", "invalid") => 400,
        ("join", "missing" | "ended" | "locked" | "banned") => match case {
            "missing" => 404,
            "ended" => 409,
            _ => 403,
        },
        ("kick" | "end", "invalid") | ("kick", "bad_body") => 400,
        ("kick" | "end", "foreign") => 403,
        ("kick", "missing") => 403,
        ("end", "repeat") => 403,
        ("kick" | "end", _) => 204,
        ("knock", "invalid") => 400,
        ("knock", "missing") => 404,
        ("knock", _) => 201,
        ("decide", "success") => 200,
        ("decide", "deny") => 204,
        ("decide", "invalid" | "bad_action" | "bad_request") => 400,
        ("decide", "repeat" | "missing" | "foreign") => 422,
        ("bo_open", "success") => 201,
        ("bo_open", "foreign") => 403,
        ("bo_open", "invalid") => 400,
        ("bo_open", "zero") => 422,
        ("bo_open", "repeat") => 422,
        ("bo_assign", "foreign") => 403,
        ("bo_assign", "invalid") => 400,
        ("bo_assign", "unknown") => 422,
        ("bo_assign", _) => 204,
        ("bo_close", "foreign") => 403,
        ("bo_close", "invalid") => 400,
        ("bo_close", _) => 204,
        ("bo_join", "success" | "repeat") => 200,
        ("bo_join", "foreign") => 403,
        ("bo_join", "invalid") => 400,
        ("pub_create", "success" | "repeat") => 201,
        ("pub_create", "foreign" | "not_allowed") => 404,
        ("pub_create", "invalid" | "oversize" | "trailing") => 400,
        ("pub_create", "guest_off") => 404,
        ("pub_poll", "success" | "pending" | "denied" | "repeat") => 200,
        ("pub_poll", "foreign") => 404,
        ("pub_poll", "invalid") => 400,
        ("webhook", "no_auth" | "bad_digest" | "expired" | "foreign") => 401,
        ("webhook", "invalid") => 400,
        ("webhook", "oversize") => 413,
        ("webhook", _) => 200,
        _ => unreachable!("no expected status for {route} {case}"),
    }
}

fn patient(dsn: &str) -> Result<setjoin_pg::AppPool, BoxError> {
    let wait = std::time::Duration::from_secs(30);
    Ok(setjoin_pg::AppPool::from_dsn_with(
        dsn,
        2,
        setjoin_pg::Timeouts {
            pool_wait: wait,
            create: wait,
            statement: wait,
        },
    )
    .map_err(|e| e.0)?
    .with_audit_keys("22".repeat(32), String::new()))
}

/// What a case seeds through the canonical reducers and plain fixture rows.
struct Seed {
    own: i64,
    own_slug: String,
    own_room: String,
    foreign: i64,
    breakouts: Vec<i64>,
    request: Option<(i64, String)>,
}

async fn scalar(c: &tokio_postgres::Client, sql: &str) -> Result<Value, BoxError> {
    let raw: String = c.query_one(sql, &[]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

async fn seed(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    route: &str,
    case: &str,
) -> Result<Seed, BoxError> {
    let mut out = Seed {
        own: 0,
        own_slug: String::new(),
        own_room: String::new(),
        foreign: 0,
        breakouts: vec![],
        request: None,
    };
    let own = scalar(
        c,
        &format!("SELECT meeting_create({},'Meet2 seed owner')::text", a.user),
    )
    .await?;
    let foreign = scalar(
        c,
        &format!(
            "SELECT meeting_create({},'Meet2 seed foreign')::text",
            b.user
        ),
    )
    .await?;
    out.own = own["meetingId"].as_i64().unwrap();
    out.own_slug = own["slug"].as_str().unwrap().to_owned();
    out.foreign = foreign["meetingId"].as_i64().unwrap();
    out.own_room = c
        .query_one(
            "SELECT room_name::text FROM meetings WHERE id=$1",
            &[&out.own],
        )
        .await?
        .get(0);
    let b_participant = matches!(
        (route, case),
        (
            "kick",
            "success" | "breakout" | "livekit_fail" | "commit_before" | "commit_after" | "repeat"
        ) | ("end", "breakouts")
            | ("bo_assign", "success" | "main" | "livekit_fail" | "repeat")
            | ("bo_join", "success" | "livekit_fail" | "repeat")
            | ("join", "redirect")
            | ("webhook", "left" | "success")
    );
    if b_participant {
        c.execute(
            "INSERT INTO meeting_participants(meeting_id,user_id,identity,role) VALUES($1,$2,'u:'||$2::bigint::text,'member')",
            &[&out.own, &b.user],
        )
        .await?;
    }
    match (route, case) {
        ("join", "locked") => {
            c.execute("UPDATE meetings SET locked=true WHERE id=$1", &[&out.own])
                .await?;
        }
        ("join", "banned") => {
            c.execute(
                "INSERT INTO meeting_participants(meeting_id,user_id,identity,role,banned_at) VALUES($1,$2,'u:'||$2::bigint::text,'member',now())",
                &[&out.own, &b.user],
            )
            .await?;
        }
        ("join", "ended") => {
            c.execute(
                "UPDATE meetings SET state='ended', ended_at=now() WHERE id=$1",
                &[&out.own],
            )
            .await?;
        }
        _ => {}
    }
    let wants_breakouts = matches!(
        (route, case),
        ("join", "redirect")
            | ("kick", "breakout")
            | ("end", "breakouts")
            | ("bo_assign", _)
            | (
                "bo_close",
                "success" | "livekit_fail" | "repeat" | "foreign"
            )
            | ("bo_join", _)
    );
    if wants_breakouts {
        let opened = scalar(
            c,
            &format!(
                "SELECT meeting_breakout_open({},{},2,NULL,false)::text",
                a.user, out.own
            ),
        )
        .await?;
        out.breakouts = opened
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["breakoutId"].as_i64().unwrap())
            .collect();
    }
    if matches!(
        (route, case),
        ("join", "redirect")
            | ("kick", "breakout")
            | ("bo_join", "success" | "livekit_fail" | "repeat")
            | ("bo_assign", "main")
    ) {
        // The foreign member already belongs to the first child room.
        c.execute(
            "UPDATE meeting_participants SET breakout_id=$1 WHERE meeting_id=$2 AND user_id=$3",
            &[&out.breakouts[0], &out.own, &b.user],
        )
        .await?;
    }
    if route == "decide" {
        let made = scalar(
            c,
            &format!(
                "SELECT meeting_join_request_create('{}','Meet2 member',{})::text",
                out.own_slug, b.user
            ),
        )
        .await?;
        out.request = Some((
            made["requestId"].as_i64().unwrap(),
            made["secret"].as_str().unwrap().to_owned(),
        ));
    }
    if route == "pub_poll" || (route == "pub_create" && case != "not_allowed") {
        c.execute(
            "UPDATE meetings SET settings=jsonb_set(settings,'{guestAllowed}','true') WHERE id=$1",
            &[&out.own],
        )
        .await?;
    }
    if route == "pub_poll" {
        let made = scalar(
            c,
            &format!(
                "SELECT meeting_join_request_create('{}','Meet2 guest')::text",
                out.own_slug
            ),
        )
        .await?;
        let id = made["requestId"].as_i64().unwrap();
        out.request = Some((id, made["secret"].as_str().unwrap().to_owned()));
        match case {
            "success" | "repeat" => {
                // The host admits the guest; the poll then mints a token.
                c.execute(&format!("SELECT meeting_admit({},{id})", a.user), &[])
                    .await?;
            }
            "denied" => {
                c.execute(&format!("SELECT meeting_deny({},{id})", a.user), &[])
                    .await?;
            }
            _ => {}
        }
    }
    if matches!(
        (route, case),
        ("end", "recording")
            | (
                "webhook",
                "egress_ended" | "egress_failed" | "egress_no_info"
            )
    ) {
        let state = if route == "end" { "active" } else { "stopping" };
        c.execute(
            "INSERT INTO meeting_recordings(meeting_id,egress_id,state,started_by,staging_key) VALUES($1,'EG_meet2_seed',$2,$3,'meet-egress/seed.mp4')",
            &[&out.own, &state, &a.user],
        )
        .await?;
    }
    Ok(out)
}

/// What one case sends. The body is a final byte string.
struct Plan {
    path: String,
    body: Vec<u8>,
    /// None sends no user token (public and webhook requests).
    who: Option<bool>,
    headers: Vec<(String, String)>,
}

fn build(route: &str, case: &str, s: &Seed, a: &fixture::Account, b: &fixture::Account) -> Plan {
    let target = match (route, case) {
        (_, "missing") => i64::MAX,
        ("knock", "foreign") => s.foreign,
        _ => s.own,
    };
    let id = target.to_string();
    // Whether the foreign account (a plain member) sends the request.
    let b_acts = match route {
        "join" => matches!(case, "foreign" | "locked" | "banned" | "redirect"),
        "knock" => !matches!(case, "foreign"),
        "bo_join" => true,
        "kick" | "end" | "decide" | "bo_open" | "bo_assign" | "bo_close" => case == "foreign",
        _ => false,
    };
    let mut who = Some(!b_acts);
    let mut headers = vec![];
    let mut path;
    let mut body = String::new();
    let identity_b = format!("u:{}", b.user);
    match route {
        "join" => {
            path = format!("/api/meet/{id}/join");
            if case == "invalid" {
                path = "/api/meet/bad/join".into();
            }
        }
        "kick" => {
            path = format!("/api/meet/{id}/kick");
            body = json!({"identity": identity_b}).to_string();
            match case {
                "invalid" => path = "/api/meet/bad/kick".into(),
                "bad_body" => body = json!({"identity": 5}).to_string(),
                "foreign" => body = json!({"identity": format!("u:{}", a.user)}).to_string(),
                _ => {}
            }
        }
        "end" => {
            path = format!("/api/meet/{id}/end");
            if case == "invalid" {
                path = "/api/meet/bad/end".into();
            }
        }
        "knock" => {
            path = format!("/api/meet/{id}/knock");
            if case == "invalid" {
                path = "/api/meet/bad/knock".into();
            }
        }
        "decide" => {
            let request = s.request.as_ref().map_or(0, |r| r.0);
            let request = if case == "missing" { i64::MAX } else { request };
            path = format!("/api/meet/{id}/requests/{request}");
            let action = match case {
                "deny" => "deny",
                "bad_action" => "approve",
                _ => "admit",
            };
            body = json!({"action": action}).to_string();
            match case {
                "invalid" => body = "{".into(),
                "bad_request" => path = format!("/api/meet/{id}/requests/bad"),
                _ => {}
            }
        }
        "bo_open" => {
            path = format!("/api/meet/{id}/breakouts");
            body = json!({"count": 2, "titles": ["Room A", "Room B"], "autoAssign": false})
                .to_string();
            match case {
                "invalid" => body = "{".into(),
                "zero" => body = json!({"count": 0}).to_string(),
                _ => {}
            }
        }
        "bo_assign" => {
            path = format!("/api/meet/{id}/breakouts/assign");
            let breakout = s.breakouts.first().copied();
            body = json!({"targetUserId": b.user, "breakoutId": breakout}).to_string();
            match case {
                "invalid" => body = "{".into(),
                "unknown" => {
                    body = json!({"targetUserId": b.user, "breakoutId": i64::MAX}).to_string()
                }
                "main" => body = json!({"targetUserId": b.user, "breakoutId": null}).to_string(),
                _ => {}
            }
        }
        "bo_close" => {
            path = format!("/api/meet/{id}/breakouts/close");
            if case == "invalid" {
                path = "/api/meet/bad/breakouts/close".into();
            }
        }
        "bo_join" => {
            path = format!("/api/meet/{id}/breakouts/join");
            body = json!({"breakoutId": s.breakouts.first().copied()}).to_string();
            if case == "invalid" {
                body = "{".into();
            }
        }
        "pub_create" => {
            who = None;
            let slug = if case == "foreign" {
                "no-such-slug"
            } else {
                s.own_slug.as_str()
            };
            path = format!("/api/public/meet/{slug}/join-request");
            body = json!({"displayName": "Meet2 <guest> & co"}).to_string();
            match case {
                "invalid" => body = "{".into(),
                "trailing" => {
                    body = r#"{"DISPLAYNAME":"Trailing","unknown":1} trailing garbage"#.into()
                }
                "oversize" => body = format!(r#"{{"displayName":"{}"}}"#, "x".repeat(5000)),
                _ => {}
            }
        }
        "pub_poll" => {
            who = None;
            let (request, secret) = s.request.clone().unwrap();
            let request = if case == "invalid" {
                "bad".to_owned()
            } else {
                request.to_string()
            };
            let slug = if case == "foreign" {
                "no-such-slug"
            } else {
                s.own_slug.as_str()
            };
            path = format!("/api/public/meet/{slug}/join-request/{request}");
            headers.push((
                "x-meet-lobby-secret".into(),
                if case == "foreign" {
                    "wrong".into()
                } else {
                    secret
                },
            ));
        }
        "webhook" => {
            who = None;
            path = "/api/meet/webhook".into();
            let room = |r: &str| json!({"name": r});
            let ev = match case {
                "unknown_event" => json!({"event":"track_published","room":room(&s.own_room)}),
                "non_uuid" => {
                    json!({"event":"participant_joined","room":room("not-a-uuid"),"participant":{"identity":identity_b}})
                }
                "left" => {
                    json!({"event":"participant_left","room":room(&s.own_room),"participant":{"identity":identity_b}})
                }
                "egress_ended" => {
                    json!({"event":"egress_ended","egressInfo":{"egressId":"EG_meet2_seed","roomName":s.own_room,"status":"EGRESS_COMPLETE","fileResults":[{"size":"2048","duration":"3000000000"}]}})
                }
                "egress_failed" => {
                    json!({"event":"egress_ended","egressInfo":{"egressId":"EG_meet2_seed","roomName":s.own_room,"status":"EGRESS_FAILED","error":"encoder stalled"}})
                }
                "egress_no_info" => json!({"event":"egress_started"}),
                "foreign" => {
                    json!({"event":"participant_joined","room":room(&s.own_room),"participant":{"identity":identity_b}})
                }
                _ => {
                    json!({"event":"participant_joined","room":room(&s.own_room),"participant":{"identity":identity_b}})
                }
            };
            body = ev.to_string();
            if case == "invalid" {
                body = r#"{"event":"participant_joined","event":"room_started"}"#.into();
            }
            if case == "oversize" {
                body = format!(
                    r#"{{"event":"room_started","room":{{"name":"{}"}}}}"#,
                    "x".repeat((1 << 20) + 1)
                );
            }
            let signed = |offset: i64, key: &str, secret: &str| {
                peripherals::webhook_token(body.as_bytes(), key, secret, offset)
            };
            match case {
                "no_auth" => {}
                "bad_digest" => headers.push((
                    "authorization".into(),
                    peripherals::webhook_token(b"another body", KEY, SECRET, 0),
                )),
                "expired" => headers.push(("authorization".into(), signed(-3600, KEY, SECRET))),
                "foreign" => headers.push((
                    "authorization".into(),
                    signed(0, KEY, "someone-elses-secret-someone-elses!"),
                )),
                _ => headers.push(("authorization".into(), signed(0, KEY, SECRET))),
            }
        }
        _ => unreachable!(),
    }
    let _ = a;
    Plan {
        path,
        body: body.into_bytes(),
        who,
        headers,
    }
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet2") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "meet2-owner").await?;
    let b = fixture::account(&c, "meet2-foreign").await?;
    let toggles = [
        "feature.meet",
        "feature.meet_breakouts",
        "meet.guest_access",
    ];
    let mut saved = Vec::new();
    for key in toggles {
        let v: Option<bool> = c
            .query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
            .await?
            .map(|r| r.get(0));
        saved.push((key, v));
    }
    let mut commit_wire = None;
    let fake = Fake::start().await;
    let result = std::panic::AssertUnwindSafe(async {
        let (method, _) = route_spec(route);
        for (key, on) in [
            ("feature.meet", case != "disabled" || route == "bo_open"),
            ("feature.meet_breakouts", !(route == "bo_open" && case == "disabled")),
            ("meet.guest_access", !(route == "pub_create" && case == "guest_off")),
        ] {
            c.execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled",
                &[&key, &on],
            )
            .await?;
        }
        let seeded = seed(&c, &a, &b, route, case).await?;
        let mut worker_app = db.app.clone();
        if let Some(cut) = match case {
            "commit_before" => Some(common::commit::CommitCut::BeforeCommit),
            "commit_after" => Some(common::commit::CommitCut::AfterCommit),
            _ => None,
        } {
            ledger("Plan meet2 COMMIT-loss proxy on the assigned application DB")?;
            let (dsn, task) = common::commit::commit_cut_proxy(db.app.as_deref().unwrap_or(&db.dsn), cut).await;
            worker_app = Some(dsn);
            commit_wire = Some(task);
        }
        let asr = (case != "no_asr").then_some("http://127.0.0.1:1");
        let livekit_url = format!("ws://{}", fake.addr);
        fake.fail((case == "livekit_fail").then_some(match route {
            "join" | "bo_join" => "CreateRoom",
            "kick" | "bo_assign" => "RemoveParticipant",
            _ => "DeleteRoom",
        }));
        let audit_start: i64 = c.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut listeners = Vec::new();
        for channel in [
            format!("meet:{}", a.user),
            format!("meet:{}", b.user),
            format!("chat:{}", a.user),
            format!("chat:{}", b.user),
        ] {
            listeners.push((channel.clone(), db.listen(&channel).await?));
        }
        let mut baseline = snapshot_a(&c, &a, &b).await?;
        let configured = case != "unconfigured";
        let sfu_url = livekit_url;
        let adapter = setjoin_http_adapters::meet::MeetRoute::new(
            patient(worker_app.as_deref().unwrap_or(&db.dsn))?,
            std::sync::Arc::new(common::recovery_keys()),
            "mailserver".into(),
            if configured {
                setjoin_http_adapters::meet_livekit::LiveKit::new(KEY, SECRET, &sfu_url, true, asr.is_some())
            } else {
                setjoin_http_adapters::meet_livekit::LiveKit::unconfigured()
            },
        );
        let routes = RouteTable::default().with(adapter);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let plan = build(route, case, &seeded, &a, &b);
        let send = |plan: &Plan| {
            let mut request = Request::builder()
                .method(method)
                .uri(plan.path.clone())
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("x-request-id", "meet2-native");
            if let Some(a_acts) = plan.who {
                let user = if a_acts { a.user } else { b.user };
                request = request.header("authorization", format!("Bearer {}", token(user, "meet2-native")));
            }
            for (k, v) in &plan.headers {
                request = request.header(k.as_str(), v.as_str());
            }
            let body = plan.body.clone();
            async move { common::send(addr, request.body(common::full(body)).unwrap()).await }
        };
        let flags = Features::load(&c).await?;
        let path = api_path(&plan.path)?;
        let mut cursor = audit_start;
        for turn in 0..if case == "repeat" { 2 } else { 1 } {
            let first = case == "repeat" && turn == 0;
            let status = expected_status(route, if first { "success" } else { case });
            let lang = if status < 400
                || matches!(case, "livekit_fail" | "disabled" | "guest_off")
                || route == "webhook"
                || (route == "pub_create" && status == 400)
            {
                None
            } else {
                Some("en")
            };
            let start = clock(&c).await?;
            let receipts = crate::common::operation_receipts(&c).await?;
            let response = send(&plan).await;
            let mut reply = if route == "webhook" && status == 200 {
                empty_webhook(response, "meet2-native").await?
            } else {
                reply(response, status, "meet2-native", lang, case.starts_with("commit_")).await?
            };
            let window = Window {
                start,
                end: clock(&c).await?,
            };
            if case.starts_with("commit_") {
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), commit_wire.take().ok_or("COMMIT proxy")?).await???;
                let changed = case == "commit_after";
                assert_eq!(cut == common::commit::CommitCut::AfterCommit, changed);
            }
            assert_eq!(crate::common::operation_receipts(&c).await?, receipts);
            let after = snapshot_a(&c, &a, &b).await?;
            let pushes = events(&mut listeners, &c).await?;
            let audit = audit_rows(&c, cursor, &a, &b).await?;
            let calls = fake.drain();
            let action = Action {
                route,
                case,
                status,
                turn,
                path,
                seed: &seeded,
                a: a.user,
                b: b.user,
                flags: &flags,
                window,
            };
            let mut expect = Expect {
                state: baseline.clone(),
                pushes: vec![],
                calls: vec![],
                body: Value::Null,
            };
            if status < 300 || status == 502 || case == "commit_after" {
                action.apply(&mut expect, &after, &reply.body)?;
            }
            if status >= 400 {
                expect.body = action.error()?;
            }
            decode_tokens(&mut reply.body);
            check::same("room response", &expect.body, &reply.body)?;
            check::same("room rows", &expect.state, &after)?;
            check::same("room core audit", &json!([]), &audit)?;
            check::same("room push", &json!(expect.pushes), &pushes)?;
            // Neither child lookup orders siblings. Only the first two deletions
            // can trade places. Ending the meeting must evict the parent last.
            if (route == "bo_close" && !expect.calls.is_empty())
                || (route, case) == ("end", "breakouts")
            {
                assert_eq!(calls.len(), expect.calls.len());
                if calls[0] == expect.calls[1] {
                    expect.calls.swap(0, 1);
                }
            }
            check::same("SFU calls", &json!(expect.calls), &json!(calls))?;
            baseline = after;
            cursor = audit_cursor(&c).await?;
        }
        active(addr).await?;
        server.abort();
        let _ = server.await;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if let Some(task) = commit_wire {
        task.abort();
        let _ = task.await;
        ledger("Reaped failed meet2 COMMIT proxy")?;
    }
    // Public join requests and breakouts cascade with their meetings.
    cleanup(&c, &[&a, &b]).await?;
    for (key, value) in saved {
        match value {
            Some(v) => {
                c.execute(
                    "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                    &[&key, &v],
                )
                .await?;
            }
            None => {
                c.execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                    .await?;
            }
        }
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

/// Base snapshot plus every table the sub-router-a routes can write.
async fn snapshot_a(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<Value, BoxError> {
    let mut out = snapshot(c, a, b).await?;
    let users = vec![a.user, b.user];
    for (name, sql) in [
        (
            "meeting_breakouts",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY meeting_id,idx,id),'[]')::text FROM meeting_breakouts t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        ),
        (
            "meeting_join_requests",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_join_requests t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        ),
        (
            "meeting_lobby_mint_fences",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY join_request_id,identity),'[]')::text FROM meeting_lobby_mint_fences t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        ),
        (
            "meeting_recordings",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_recordings t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        ),
    ] {
        let raw: String = c.query_one(sql, &[&users]).await?.get(0);
        out[name] = serde_json::from_str(&raw)?;
    }
    Ok(out)
}

struct Action<'a> {
    route: &'a str,
    case: &'a str,
    status: u16,
    turn: usize,
    path: &'a str,
    seed: &'a Seed,
    a: i64,
    b: i64,
    flags: &'a Features,
    window: Window,
}
struct Expect {
    state: Value,
    pushes: Vec<Value>,
    calls: Vec<Value>,
    body: Value,
}

impl Action<'_> {
    fn error(&self) -> Result<Value, BoxError> {
        let path = self.path;
        let plain = |detail| check::problem(self.status, "", detail);
        let problem = |detail| check::problem(self.status, path, detail);
        Ok(match (self.route, self.case) {
            (_, "disabled" | "guest_off") => plain("not found"),
            (_, "unconfigured") => unavailable(path, "meet is not configured (LIVEKIT_* missing)"),
            (_, "commit_before" | "commit_after") => unknown(path),
            (r, "livekit_fail") => plain(match r {
                "kick" => "kicked, but eviction failed; will be retried",
                "end" => "ended, but eviction failed; will be retried",
                "join" => "could not prepare the meeting room",
                "bo_join" => "could not prepare the breakout room",
                "bo_assign" => "assigned, but the move could not be confirmed; will be retried",
                "bo_close" => "closed, but some rooms could not be evicted; will be retried",
                _ => return Err("unknown SFU failure".into()),
            }),
            ("webhook", "invalid") => plain("invalid webhook payload"),
            ("webhook", "oversize") => plain("webhook body too large"),
            ("webhook", _) if self.status == 401 => plain("invalid webhook signature"),
            ("pub_create", _) if self.status == 400 => plain("invalid JSON"),
            ("decide", "bad_action") => problem("action must be \"admit\" or \"deny\""),
            ("decide", "bad_request") | ("pub_poll", "invalid") => problem("invalid request id"),
            ("join" | "kick" | "knock" | "end" | "bo_close", "invalid") => {
                problem("invalid meeting id")
            }
            (_, "invalid" | "bad_body") => problem("invalid JSON"),
            ("join", "locked") => meet_error(path, "BZ187"),
            ("join", "ended") => meet_error(path, "BZ190"),
            ("knock", "missing") => {
                let mut p = meet_error(path, "BZ185");
                p["detail"] = json!("meeting not found");
                p
            }
            ("decide", _) => meet_error(path, "BZ189"),
            ("bo_open", "zero") => meet_error(path, "BZ188"),
            ("bo_open", "repeat") | ("bo_assign", "unknown") => meet_error(path, "BZ201"),
            _ if self.status == 403 => meet_error(path, "BZ186"),
            _ if self.status == 404 => meet_error(path, "BZ185"),
            _ => return Err("missing expected problem".into()),
        })
    }

    fn apply(&self, exp: &mut Expect, after: &Value, body: &Value) -> Result<(), BoxError> {
        let meeting = self.seed.own;
        let user = self.b;
        let identity = format!("u:{user}");
        let main = self.seed.own_room.as_str();
        let child = || -> Result<&str, BoxError> {
            after["meeting_breakouts"][0]["room_name"]
                .as_str()
                .ok_or_else(|| "missing child room".into())
        };
        match self.route {
            "join" | "bo_join" => {
                let breakout = self.route == "bo_join" || self.case == "redirect";
                let owner = !breakout && self.case != "foreign";
                let room = if breakout { child()? } else { main };
                exp.calls.push(room_call(
                    "CreateRoom",
                    room,
                    breakout.then_some("breakout"),
                ));
                if !owner && self.route == "join" {
                    self.member(exp, after, self.b)?;
                }
                if self.status == 200 {
                    let (who, label) = if owner {
                        (self.a, "meet2-owner")
                    } else {
                        (self.b, "meet2-foreign")
                    };
                    exp.body = self.session(body, &format!("u:{who}"), label, room, owner)?;
                    if self.route == "join" {
                        exp.body["captionsConfigured"] = json!(self.case != "no_asr");
                        let m = row(&exp.state["meetings"], "id", meeting)?;
                        let mut view = if owner {
                            detail(m, true, true, self.flags, &exp.state, "meet2-owner")?
                        } else {
                            let mut projection = exp.state.clone();
                            projection["meeting_participants"]
                                .as_array_mut()
                                .unwrap()
                                .retain(|p| p["user_id"] == self.a);
                            let mut v =
                                detail(m, true, true, self.flags, &projection, "meet2-owner")?;
                            v["myRole"] = json!("member");
                            v["attendance"] = json!([]);
                            v
                        };
                        if breakout {
                            view["myBreakoutId"] = json!(self.seed.breakouts[0]);
                            view["breakouts"] = json!(self
                                .seed
                                .breakouts
                                .iter()
                                .enumerate()
                                .map(|(i, id)| json!({"idx":i+1,"breakoutId":id,"title":null}))
                                .collect::<Vec<_>>());
                        }
                        exp.body["meeting"] = view;
                    }
                }
            }
            "kick" => {
                let at = self
                    .window
                    .time(participant(&mut after.clone(), meeting, user)?, "banned_at")?;
                let p = participant(&mut exp.state, meeting, user)?;
                p["banned_at"] = at.clone();
                p["left_at"] = at;
                p["breakout_id"] = Value::Null;
                exp.pushes.push(notice(
                    self.a,
                    meeting,
                    "participant_kicked",
                    json!({"identity":identity}),
                ));
                if self.status != 503 {
                    exp.calls.push(room_call(
                        "RemoveParticipant",
                        if self.case == "breakout" {
                            child()?
                        } else {
                            main
                        },
                        Some(&identity),
                    ));
                }
            }
            "end" | "bo_close" => {
                let end = self.route == "end";
                let mut changed = false;
                let mut at = None;
                if end {
                    let t = self
                        .window
                        .time(row(&after["meetings"], "id", meeting)?, "ended_at")?;
                    let m = expected_row(&mut exp.state, "meetings", meeting)?;
                    m["state"] = json!("ended");
                    m["ended_at"] = t.clone();
                    at = Some(t);
                    if self.case == "recording" {
                        exp.state["meeting_recordings"][0]["state"] = json!("stopping");
                        exp.calls.push(stop_egress("EG_meet2_seed"));
                    }
                }
                for b in exp.state["meeting_breakouts"].as_array_mut().unwrap() {
                    if b["state"] != "open" {
                        continue;
                    }
                    let actual = row(&after["meeting_breakouts"], "id", fresh_id(b)?)?;
                    let t = self.window.time(actual, "closed_at")?;
                    if let Some(existing) = &at {
                        check::same("close transaction time", existing, &t)?;
                    }
                    at = Some(t.clone());
                    b["state"] = json!("closed");
                    b["closed_at"] = t;
                    changed = true;
                    exp.calls.push(room_call(
                        "DeleteRoom",
                        b["room_name"].as_str().unwrap(),
                        None,
                    ));
                }
                for p in exp.state["meeting_participants"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .filter(|p| p["meeting_id"] == meeting)
                {
                    let uid = p["user_id"].as_i64().unwrap();
                    if changed {
                        exp.pushes
                            .push(notice(uid, meeting, "breakout_closed", Value::Null));
                        p["breakout_id"] = Value::Null;
                    }
                    if end {
                        exp.pushes.push(notice(
                            uid,
                            meeting,
                            "meeting_state",
                            json!({"state":"ended"}),
                        ));
                        p["left_at"] = at.clone().unwrap();
                    }
                }
                if end {
                    exp.calls.push(room_call("DeleteRoom", main, None));
                }
            }
            "bo_assign" => {
                let to = (self.case != "main").then_some(self.seed.breakouts[0]);
                let p = participant(&mut exp.state, meeting, user)?;
                let from = if p["breakout_id"].is_null() {
                    main
                } else {
                    child()?
                };
                exp.calls
                    .push(room_call("RemoveParticipant", from, Some(&identity)));
                p["breakout_id"] = json!(to);
                for uid in [self.a, user] {
                    exp.pushes.push(notice(
                        uid,
                        meeting,
                        "breakout_assigned",
                        json!({"identity":identity,"breakoutId":to}),
                    ));
                }
            }
            "bo_open" => {
                let mut opened = vec![];
                for (i, title) in ["Room A", "Room B"].iter().enumerate() {
                    let b = &after["meeting_breakouts"][i];
                    let id = fresh_id(b)?;
                    let room = b["room_name"].as_str().ok_or("child room")?;
                    assert!(valid_room(room));
                    let at = self.window.time(b, "created_at")?;
                    append(
                        &mut exp.state,
                        "meeting_breakouts",
                        json!({"id":id,"meeting_id":meeting,"idx":i+1,"title":title,"room_name":room,"state":"open","created_at":at,"closed_at":null}),
                    )?;
                    opened.push(json!({"breakoutId":id,"idx":i+1,"title":title,"roomName":room}));
                    exp.calls
                        .push(room_call("CreateRoom", room, Some("breakout")));
                }
                exp.body = json!({"breakouts":opened});
                exp.pushes.push(notice(
                    self.a,
                    meeting,
                    "breakout_opened",
                    json!({"count":2}),
                ));
            }
            "pub_create" | "knock" => {
                let (target, host, who, name) = match (self.route, self.case) {
                    ("knock", "foreign") => {
                        (self.seed.foreign, self.b, Some(self.a), "meet2-owner")
                    }
                    ("knock", _) => (meeting, self.a, Some(self.b), "meet2-foreign"),
                    _ => (meeting, self.a, None, "Meet2 <guest> & co"),
                };
                let added = one_added(&exp.state, after, "meeting_join_requests")?;
                let id = fresh_id(added)?;
                let at = self.window.time(added, "created_at")?;
                let expiry = self.window.deadline(added, "expires_at", 900)?;
                let code = added["secret"].as_str().ok_or("missing lobby reference")?;
                assert!(code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()));
                append(
                    &mut exp.state,
                    "meeting_join_requests",
                    json!({"id":id,"meeting_id":target,"user_id":who,"display_name":name,"secret":code,"state":"pending","created_at":at,"expires_at":expiry,"decided_by":null,"decided_at":null}),
                )?;
                exp.body = json!({"requestId":id,"secret":code});
                exp.pushes
                    .push(notice(host, target, "join_request_created", Value::Null));
            }
            "decide" => {
                let id = self.seed.request.as_ref().unwrap().0;
                let admitted = self.case != "deny";
                let r = expected_row(&mut exp.state, "meeting_join_requests", id)?;
                r["state"] = json!(if admitted { "admitted" } else { "denied" });
                r["decided_by"] = json!(self.a);
                r["decided_at"] = self.window.time(
                    row(&after["meeting_join_requests"], "id", id)?,
                    "decided_at",
                )?;
                if admitted {
                    self.member(exp, after, self.a)?;
                    exp.body = json!({"identity":identity});
                    for uid in [self.a, self.b] {
                        exp.pushes.push(notice(
                            uid,
                            meeting,
                            "join_request_decided",
                            json!({"requestId":id,"state":"admitted"}),
                        ));
                    }
                }
            }
            "pub_poll" => match self.case {
                "denied" => exp.body = json!({"state":"denied"}),
                "pending" => exp.body = json!({"state":"pending","recordingActive":false}),
                _ => {
                    let id = self.seed.request.as_ref().unwrap().0;
                    let who = format!("g:{id}");
                    if self.turn == 0 {
                        let fence = one_added(&exp.state, after, "meeting_lobby_mint_fences")?;
                        let start = self.window.time(fence, "first_mint_at")?;
                        let end = self.window.deadline(fence, "expires_at", 900)?;
                        append(
                            &mut exp.state,
                            "meeting_lobby_mint_fences",
                            json!({"join_request_id":id,"meeting_id":meeting,"identity":who,"first_mint_at":start,"expires_at":end}),
                        )?;
                    }
                    exp.body = self.session(body, &who, "Meet2 guest", main, false)?;
                    exp.body["state"] = json!("admitted");
                    exp.body["captionsOn"] = json!(false);
                    exp.body["ccIdentity"] = json!(format!("cc:{meeting}"));
                }
            },
            "webhook" => match self.case {
                "left" | "success" => {
                    let key = if self.case == "left" {
                        "left_at"
                    } else {
                        "joined_at"
                    };
                    participant(&mut exp.state, meeting, user)?[key] = self
                        .window
                        .time(participant(&mut after.clone(), meeting, user)?, key)?;
                }
                "egress_failed" | "egress_ended" => {
                    let rec = &mut exp.state["meeting_recordings"][0];
                    rec["stopped_at"] = self
                        .window
                        .time(&after["meeting_recordings"][0], "stopped_at")?;
                    let phase = if self.case == "egress_ended" {
                        rec["state"] = json!("pending_ingest");
                        rec["size_bytes"] = json!(2048);
                        rec["duration_ms"] = json!(3000);
                        "stopped"
                    } else {
                        rec["state"] = json!("failed");
                        rec["error"] = json!("encoder stalled");
                        "failed"
                    };
                    exp.pushes.push(notice(
                        self.a,
                        meeting,
                        "recording_state",
                        json!({"recordingId":fresh_id(rec)?,"state":phase}),
                    ));
                }
                "egress_no_info" | "unknown_event" | "non_uuid" | "repeat" => {}
                _ => return Err("unplanned webhook outcome".into()),
            },
            _ => return Err("unplanned meeting action".into()),
        }
        Ok(())
    }

    fn session(
        &self,
        body: &Value,
        who: &str,
        name: &str,
        room: &str,
        owner: bool,
    ) -> Result<Value, BoxError> {
        let ttl = if who.starts_with("g:") { 14400 } else { 60 };
        // JWT times use whole Unix seconds. Check the signed values before
        // decode_tokens replaces them with the relative lifetime.
        let token = body["token"].as_str().ok_or("missing join token")?;
        let claims = peripherals::verify(token, SECRET).ok_or("invalid join token")?;
        let issued = claims["iat"].as_i64().ok_or("missing issue time")?;
        let window = self.window.start.as_second()..=self.window.end.as_second();
        assert!(window.contains(&issued), "iat {issued} outside {window:?}");
        assert_eq!(claims["nbf"], issued);
        let expiry = issued.checked_add(ttl).ok_or("join expiry overflow")?;
        assert_eq!(claims["exp"], expiry);
        let expires = jiff::Timestamp::from_second(expiry)?.to_string();
        let mut grant = json!({"room":room,"roomJoin":true,"canPublish":true,"canSubscribe":true,"canPublishData":true,"canUpdateOwnMetadata":false});
        if owner {
            grant["roomAdmin"] = json!(true);
        }
        Ok(
            json!({"recordingActive":false,"wsPath":"/rtc","expiresAt":expires,"token":{"header":{"alg":"HS256","typ":"JWT"},"claims":{"iss":KEY,"sub":who,"identity":who,"name":name,"video":grant,"ttl":ttl,"iat_equals_nbf":true}}}),
        )
    }

    fn member(&self, exp: &mut Expect, after: &Value, actor: i64) -> Result<(), BoxError> {
        let meeting = self.seed.own;
        let channel = row(&exp.state["meetings"], "id", meeting)?["chat_channel_id"]
            .as_i64()
            .ok_or("meeting channel")?;
        if self.case != "redirect" {
            let mut copy = after.clone();
            let p = participant(&mut copy, meeting, self.b)?;
            let id = fresh_id(p)?;
            let created = self.window.time(p, "created_at")?;
            append(
                &mut exp.state,
                "meeting_participants",
                json!({"id":id,"meeting_id":meeting,"user_id":self.b,"identity":format!("u:{}",self.b),"role":"member","created_at":created,"joined_at":null,"left_at":null,"banned_at":null,"breakout_id":null,"guest_display_name":null}),
            )?;
            exp.state["meeting_participants"]
                .as_array_mut()
                .unwrap()
                .sort_by_key(|p| {
                    (
                        p["meeting_id"].as_i64(),
                        p["identity"].as_str().unwrap().to_owned(),
                    )
                });
        }
        let member = after["chat_channel_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["channel_id"] == channel && m["user_id"] == self.b)
            .ok_or("new member")?;
        let joined = self.window.time(member, "joined_at")?;
        append(
            &mut exp.state,
            "chat_channel_members",
            json!({"channel_id":channel,"user_id":self.b,"role":"member","joined_at":joined,"last_read_seq":0,"notif_level":"all","can_post":null,"history_floor_seq":null}),
        )?;
        exp.state["chat_channel_members"]
            .as_array_mut()
            .unwrap()
            .sort_by_key(|p| (p["channel_id"].as_i64(), p["user_id"].as_i64()));
        if self.flags.compliance {
            let new = one_added(&exp.state, after, "chat_audit_log")?;
            let at = self.window.time(new, "occurred_at")?;
            append(
                &mut exp.state,
                "chat_audit_log",
                json!({"channel_id":channel,"occurred_at":at,"user_id":actor,"ip":null,"action":"member.join","target_type":"member","target_id":self.b,"before_state":null,"after_state":{"userId":self.b,"role":"member"},"notes":null}),
            )?;
        }
        Ok(())
    }
}
