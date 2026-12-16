//! Meeting discovery, creation and host controls over the mounted HTTP API.
use crate::common;
use crate::meet_checks::*;
use setjoin_conformance::check;
#[path = "common/meet_fixture.rs"]
mod meet_fixture;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use meet_fixture::{audit_rows, cleanup, events, ledger, snapshot, token};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::collections::BTreeMap;

macro_rules! cases {
    ($($name:ident = $route:literal, $case:literal;)*) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($route, $case).await
        }
    )*};
}
cases! {
    list_success = "list", "success";
    list_foreign = "list", "foreign";
    list_invalid = "list", "invalid";
    list_disabled = "list", "disabled";
    list_unconfigured = "list", "unconfigured";
    get_success = "get", "success";
    get_foreign = "get", "foreign";
    get_invalid = "get", "invalid";
    get_missing = "get", "missing";
    by_slug_success = "by_slug", "success";
    by_slug_foreign = "by_slug", "foreign";
    by_slug_invalid = "by_slug", "invalid";
    create_success = "create", "success";
    create_foreign = "create", "foreign";
    create_invalid = "create", "invalid";
    create_repeat = "create", "repeat";
    create_empty_title = "create", "empty_title";
    create_bad_window = "create", "bad_window";
    create_bad_time = "create", "bad_time";
    create_wrong_type = "create", "wrong_type";
    create_trailing_json = "create", "trailing_json";
    create_folded = "create", "folded";
    create_unowned_event = "create", "unowned_event";
    create_disabled = "create", "disabled";
    create_language = "create", "language";
    lock_success = "lock", "success";
    lock_foreign = "lock", "foreign";
    lock_invalid = "lock", "invalid";
    lock_repeat = "lock", "repeat";
    lock_bad_body = "lock", "bad_body";
    lock_missing = "lock", "missing";
    lock_commit_before = "lock", "commit_before";
    lock_commit_after = "lock", "commit_after";
    settings_success = "settings", "success";
    settings_foreign = "settings", "foreign";
    settings_invalid = "settings", "invalid";
    settings_repeat = "settings", "repeat";
    settings_bad_body = "settings", "bad_body";
    role_success = "role", "success";
    role_foreign = "role", "foreign";
    role_invalid = "role", "invalid";
    role_repeat = "role", "repeat";
    role_bad_role = "role", "bad_role";
    role_bad_body = "role", "bad_body";
    role_ended = "role", "ended";
}
/// #160: Meet JSON endpoints return 413 Request Entity Too Large (not 400 "invalid JSON")
/// when the request body exceeds the 1 MiB cap.
#[tokio::test]
async fn oversize_body_returns_413() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet1-oversize") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "meet1-oversize").await?;
    let toggle: Option<bool> = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.meet'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    let result = std::panic::AssertUnwindSafe(async {
        c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.meet',true) ON CONFLICT (key) DO UPDATE SET enabled=true",
            &[],
        )
        .await?;
        let created: Value = serde_json::from_str(
            &c.query_one("SELECT meeting_create($1,$2)::text", &[&a.user, &"Oversize test"])
                .await?
                .get::<_, String>(0),
        )?;
        let meeting_id = created["meetingId"].as_i64().unwrap();
        let adapter = setjoin_http_adapters::meet::MeetRoute::new(
            setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 1)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new()),
            std::sync::Arc::new(common::recovery_keys()),
            "mailserver".into(),
            setjoin_http_adapters::meet_livekit::LiveKit::new("meet1-key", "meet1-secret", "ws://127.0.0.1:1", false, false),
        );
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let oversize = format!("{{\"title\":\"{}\"}}", "x".repeat((1 << 20) + 128));
        for uri in [
            "/api/meet".to_owned(),
            format!("/api/meet/{meeting_id}/role"),
            format!("/api/meet/{meeting_id}/kick"),
        ] {
            let resp = common::send(
                addr,
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", format!("Bearer {}", token(a.user, "meet1-oversize")))
                    .header("content-type", "application/json")
                    .header("x-request-id", "meet1-oversize")
                    .body(common::full(oversize.clone()))
                    .unwrap(),
            )
            .await;
            let status = resp.status().as_u16();
            let body = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
            assert_eq!(status, 413, "{uri}: expected 413, got {status}: {body}");
            assert!(body.contains("exceeds the allowed size"), "{uri}: unexpected 413 body: {body}");
        }
        server.abort();
        let _ = server.await;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    cleanup(&c, &[&a]).await?;
    match toggle {
        Some(v) => {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.meet'",
                &[&v],
            )
            .await?;
        }
        None => {
            c.execute("DELETE FROM feature_toggles WHERE key='feature.meet'", &[])
                .await?;
        }
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn route_spec(route: &str) -> (&'static str, &'static str, bool) {
    match route {
        "list" => ("GET", "/meet", false),
        "create" => ("POST", "/meet", true),
        "get" => ("GET", "/meet/{id}", false),
        "by_slug" => ("GET", "/meet/by-slug/{slug}", false),
        "lock" => ("POST", "/meet/{id}/lock", true),
        "settings" => ("POST", "/meet/{id}/settings", true),
        "role" => ("POST", "/meet/{id}/role", true),
        _ => unreachable!("unknown meet route"),
    }
}

fn expected_status(route: &str, case: &str) -> u16 {
    let (_, _, writing) = route_spec(route);
    match case {
        "disabled" => 404,
        "commit_before" | "commit_after" => 503,
        "unconfigured" => 503,
        "invalid" if route == "list" => 200,
        "invalid" if route == "by_slug" => 404,
        "invalid" => 400,
        "missing" if route == "get" => 404,
        "missing" => 403,
        "bad_body" | "bad_time" | "wrong_type" | "trailing_json" | "language" => 400,
        "folded" | "empty_title" | "bad_window" | "unowned_event" | "bad_role" => 422,
        "ended" if route == "role" => 409,
        "foreign" if matches!(route, "create" | "lock" | "settings" | "role") => 403,
        _ if route == "create" => 201,
        _ if writing => 204,
        _ => 200,
    }
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet1") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "meet1-owner").await?;
    let b = fixture::account(&c, "meet1-foreign").await?;
    let toggle: Option<bool> = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.meet'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    let mut commit_wire = None;
    let result = std::panic::AssertUnwindSafe(async {
        let (method, _, _) = route_spec(route);
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.meet',$1) ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled", &[&(case != "disabled")]).await?;
        // Seed one meeting per principal through the canonical reducer.
        let mut seeded = BTreeMap::new();
        for (who, user) in [("owner", a.user), ("foreign", b.user)] {
            let created: Value = serde_json::from_str(&c.query_one("SELECT meeting_create($1,$2)::text", &[&user, &format!("Meet1 seed {who}")]).await?.get::<_, String>(0))?;
            seeded.insert(who, created);
        }
        let own_id = seeded["owner"]["meetingId"].as_i64().unwrap();
        let foreign_id = seeded["foreign"]["meetingId"].as_i64().unwrap();
        let own_slug = seeded["owner"]["slug"].as_str().unwrap().to_owned();
        let foreign_slug = seeded["foreign"]["slug"].as_str().unwrap().to_owned();
        let foreign_channel = seeded["foreign"]["chatChannelId"].as_i64().unwrap();
        if case == "ended" {
            c.execute("UPDATE meetings SET state='ended', ended_at=now() WHERE id=$1 AND owner_user_id=$2", &[&own_id, &a.user]).await?;
        }
        if route == "role" {
            c.execute("INSERT INTO meeting_participants(meeting_id,user_id,identity,role) VALUES($1,$2,'u:'||$2::bigint::text,'member')", &[&own_id, &b.user]).await?;
        }
        let mut worker_app = db.app.clone();
        if let Some(cut) = match case {
            "commit_before" => Some(common::commit::CommitCut::BeforeCommit),
            "commit_after" => Some(common::commit::CommitCut::AfterCommit),
            _ => None,
        } {
            ledger("Plan meet1 COMMIT-loss proxy on the assigned application DB")?;
            let (dsn, task) = common::commit::commit_cut_proxy(db.app.as_deref().unwrap_or(&db.dsn), cut).await;
            worker_app = Some(dsn);
            commit_wire = Some(task);
        }
        let (actor, _) = if matches!(case, "foreign") && matches!(route, "list") { (&b, &a) } else { (&a, &b) };
        // After seeding, so only the request's own effects are observed.
        let audit_start: i64 = c.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut listeners = Vec::new();
        for channel in [format!("meet:{}", a.user), format!("meet:{}", b.user), format!("chat:{}", a.user), format!("chat:{}", b.user)] {
            listeners.push((channel.clone(), db.listen(&channel).await?));
        }
        let baseline = snapshot(&c, &a, &b).await?;
        let adapter = setjoin_http_adapters::meet::MeetRoute::new(
            setjoin_pg::AppPool::from_dsn(worker_app.as_deref().unwrap_or(&db.dsn), 1).map_err(|e| e.0)?.with_audit_keys("22".repeat(32), String::new()),
            std::sync::Arc::new(common::recovery_keys()),
            "mailserver".into(),
            if case == "unconfigured" {
                setjoin_http_adapters::meet_livekit::LiveKit::unconfigured()
            } else {
                setjoin_http_adapters::meet_livekit::LiveKit::new("meet1-key", "meet1-secret", "ws://127.0.0.1:1", false, false)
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

        let target_id = if matches!(case, "foreign") && route != "list" && route != "create" {
            foreign_id
        } else if case == "missing" {
            i64::MAX
        } else {
            own_id
        };
        let target_slug = if case == "foreign" { &foreign_slug } else { &own_slug };
        let mut request_path = match route {
            "list" => "/api/meet".to_owned(),
            "create" => "/api/meet".to_owned(),
            "by_slug" => format!("/api/meet/by-slug/{}", if case == "invalid" { "no-such-slug" } else { target_slug }),
            "get" => format!("/api/meet/{target_id}"),
            other => format!("/api/meet/{target_id}/{other}"),
        };
        if case == "invalid" && matches!(route, "get" | "lock" | "settings" | "role") {
            request_path = request_path.replacen(&target_id.to_string(), "bad", 1);
        }
        if route == "list" && case == "invalid" {
            request_path.push_str("?limit=bad&offset=bad");
        }
        let identity = format!("u:{}", b.user);
        let mut body = match route {
            "create" => json!({"title":"Meet1 created","scheduledStart":"2026-11-20T10:00:00Z","scheduledEnd":"2026-11-20T11:00:00Z","guestAllowed":true}).to_string(),
            "lock" => json!({"locked":true}).to_string(),
            "settings" => json!({"guestAllowed":true}).to_string(),
            "role" => json!({"identity":identity,"role":"cohost"}).to_string(),
            _ => String::new(),
        };
        match (route, case) {
            ("create", "foreign") => body = json!({"title":"Meet1 spoof","chatChannelId":foreign_channel,"ownerUserId":b.user,"userId":b.user}).to_string(),
            ("create", "invalid" | "language") => body = "{".into(),
            ("create", "empty_title") => body = json!({"title":"   "}).to_string(),
            ("create", "bad_window") => body = json!({"title":"Meet1 window","scheduledStart":"2026-11-20T11:00:00Z","scheduledEnd":"2026-11-20T10:00:00Z"}).to_string(),
            ("create", "bad_time") => body = json!({"title":"Meet1 time","scheduledStart":"tomorrow"}).to_string(),
            ("create", "wrong_type") => body = json!({"title":5}).to_string(),
            ("create", "trailing_json") => body = r#"{"TITLE":"Go json","title":null,"future":1e400} trailing"#.into(),
            ("create", "folded") => body = r#"{"TiTlE":"Folded","GUESTALLOWED":null,"guestAllowed":true}"#.into(),
            ("create", "unowned_event") => body = json!({"title":"Meet1 event","calendarEventId":999999999}).to_string(),
            ("lock" | "settings" | "role", "invalid") => body = "{".into(),
            ("lock", "bad_body") => body = json!({"locked":"yes"}).to_string(),
            ("settings", "bad_body") => body = json!({"guestAllowed":"yes"}).to_string(),
            ("role", "bad_body") => body = json!({"identity":5,"role":"cohost"}).to_string(),
            ("role", "bad_role") => body = json!({"identity":identity,"role":"king"}).to_string(),
            _ => {}
        }
        let send = |body: String| {
            let token = token(actor.user, "meet1-native");
            let language = if case == "language" { "zh-CN, en;q=0.8" } else { "en" };
            let uri = request_path.clone();
            async move {
                common::send(
                    addr,
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .header("x-request-id", "meet1-native")
                        .header("accept-language", language)
                        .body(common::full(body))
                        .unwrap(),
                )
                .await
            }
        };
        let flags = Features::load(&c).await?;
        let mut before = baseline;
        let mut audit_start = audit_start;
        let path = api_path(&request_path)?;
        for _ in 0..if case == "repeat" { 2 } else { 1 } {
            let status = expected_status(route, case);
            let language = if case == "disabled" || status < 400 {
                None
            } else if case == "language" {
                Some("zh-CN")
            } else {
                Some("en")
            };
            let from = clock(&c).await?;
            let receipts = crate::common::operation_receipts(&c).await?;
            let reply = reply(send(body.clone()).await, status, "meet1-native", language, case.starts_with("commit_")).await?;
            let until = clock(&c).await?;
            let mut changed = status < 300;
            if case.starts_with("commit_") {
                changed = case == "commit_after";
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), commit_wire.take().ok_or("COMMIT proxy")?).await???;
                assert_eq!(cut == common::commit::CommitCut::AfterCommit, changed);
            }
            assert_eq!(crate::common::operation_receipts(&c).await?, receipts);
            let after = snapshot(&c, &a, &b).await?;
            let audit = audit_rows(&c, audit_start, &a, &b).await?;
            let notices = events(&mut listeners, &c).await?;
            let mut wanted = before.clone();
            let mut pushes = vec![];
            let mut audits = vec![];
            let mut expected = Value::Null;
            if changed {
                let own = row(&before["meetings"], "id", own_id)?;
                match route {
                    "list" => {
                        let m = row(&before["meetings"], "owner_user_id", actor.user)?;
                        expected = json!([summary(m, true, true)]);
                    }
                    "get" | "by_slug" => {
                        let m = row(&before["meetings"], "id", target_id)?;
                        expected = detail(m, case != "foreign", route == "by_slug", &flags, &before, "meet1-owner")?;
                    }
                    "create" => {
                        let seed_channel = own["chat_channel_id"].as_i64().ok_or("seed channel")?;
                        let created = one_added(&before, &after, "meetings")?;
                        let id = fresh_id(created)?;
                        let channel = fresh_id(one_added(&before, &after, "chat_channels")?)?;
                        let created_at = timestamp(created, "created_at", from, until)?;
                        let room = created["room_name"].as_str().ok_or("room UUID")?;
                        let slug = created["slug"].as_str().ok_or("slug")?;
                        assert!(valid_room(room));
                        assert_eq!(slug.len(), 12);
                        assert!(slug.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')));
                        let mut meeting = own.clone();
                        meeting["id"] = json!(id);
                        meeting["title"] = json!("Meet1 created");
                        meeting["scheduled_start"] = json!("2026-11-20T10:00:00+00:00");
                        meeting["scheduled_end"] = json!("2026-11-20T11:00:00+00:00");
                        meeting["settings"] = json!({"guestAllowed":true});
                        meeting["chat_channel_id"] = json!(channel);
                        meeting["room_name"] = json!(room);
                        meeting["slug"] = json!(slug);
                        meeting["created_at"] = created_at.clone();
                        append(&mut wanted, "meetings", meeting)?;
                        let mut participant = row(&before["meeting_participants"], "meeting_id", own_id)?.clone();
                        participant["id"] = json!(fresh_id(one_added(&before, &after, "meeting_participants")?)?);
                        participant["meeting_id"] = json!(id);
                        participant["created_at"] = created_at.clone();
                        append(&mut wanted, "meeting_participants", participant)?;
                        let mut chat = row(&before["chat_channels"], "id", seed_channel)?.clone();
                        chat["id"] = json!(channel);
                        chat["name"] = json!("Meet1 created");
                        chat["created_at"] = created_at.clone();
                        append(&mut wanted, "chat_channels", chat)?;
                        let mut member = row(&before["chat_channel_members"], "channel_id", seed_channel)?.clone();
                        member["channel_id"] = json!(channel);
                        member["joined_at"] = created_at;
                        append(&mut wanted, "chat_channel_members", member)?;
                        if flags.compliance {
                            let mut chat_audit = row(&before["chat_audit_log"], "channel_id", seed_channel)?.clone();
                            chat_audit["channel_id"] = json!(channel);
                            chat_audit["occurred_at"] = timestamp(one_added(&before, &after, "chat_audit_log")?, "occurred_at", from, until)?;
                            append(&mut wanted, "chat_audit_log", chat_audit)?;
                        }
                        audits.push(json!({"user_id":a.user,"action":"chat_channel_create","ip":null,"target_type":"chat_channel","target_id":channel,"before_state":null,"after_state":{"name":"Meet1 created","visibility":"private","topic":null},"notes":null}));
                        pushes.push(notice(a.user, id, "meeting_created", Value::Null));
                        expected = json!({"meetingId":id,"chatChannelId":channel,"roomName":room,"slug":slug});
                    }
                    "lock" => {
                        check::row_mut(&mut wanted["meetings"], "id", &json!(own_id))?["locked"] = json!(true);
                        pushes.push(notice(a.user, own_id, "meeting_state", json!({"locked":true})));
                    }
                    "settings" => {
                        check::row_mut(&mut wanted["meetings"], "id", &json!(own_id))?["settings"]["guestAllowed"] = json!(true);
                        pushes.push(notice(a.user, own_id, "meeting_state", json!({"guestAllowed":true})));
                    }
                    "role" => {
                        participant(&mut wanted, own_id, b.user)?["role"] = json!("cohost");
                        for uid in [a.user, b.user] {
                            pushes.push(notice(uid, own_id, "participant_role", json!({"identity":identity,"role":"cohost"})));
                        }
                    }
                    _ => return Err("unknown meeting command".into()),
                }
            }
            if status >= 400 {
                expected = match case {
                    "disabled" => check::problem(404, "", "not found"),
                    "unconfigured" => unavailable(path, "meet is not configured (LIVEKIT_* missing)"),
                    "commit_after" | "commit_before" => unknown(path),
                    "invalid" if matches!(route, "get" | "lock" | "settings" | "role") => check::problem(400, path, "invalid meeting id"),
                    _ if status == 400 => check::problem(400, path, "invalid JSON"),
                    _ if status == 404 => meet_error(path, "BZ185"),
                    _ if status == 403 => meet_error(path, "BZ186"),
                    _ if status == 422 => meet_error(path, "BZ188"),
                    "ended" => meet_error(path, "BZ190"),
                    _ => return Err("no meeting problem specified".into()),
                };
            }
            check::same("Meet response", &expected, &reply.body)?;
            check::same("Meet state", &wanted, &after)?;
            check::same("Meet core audit", &json!(audits), &audit)?;
            check::same("Meet notifications", &json!(pushes), &notices)?;
            audit_start = audit_cursor(&c).await?;
            before = after;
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
        ledger("Reaped failed meet1 COMMIT proxy")?;
    }
    cleanup(&c, &[&a, &b]).await?;
    match toggle {
        Some(v) => {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.meet'",
                &[&v],
            )
            .await?;
        }
        None => {
            c.execute("DELETE FROM feature_toggles WHERE key='feature.meet'", &[])
                .await?;
        }
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}
