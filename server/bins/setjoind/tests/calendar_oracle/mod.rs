//! Public booking, subscription and free/busy requests against a real HTTP listener.
//! Keep feature gates, PostgreSQL failure injection and the outbound queue
//! isolated for both attempts of each repeat case.
use crate::calendar_mail_checks::{audits, clock, notices, Reply, Window};
use crate::common::{self, BoxError};
use hyper::Request;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{
    calendar::{CalendarRoute, SubscriptionKick},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

mod effects;
mod expected;
mod mail;
const REQUEST_ID: &str = "booking-http";
const BOOKER: &str = "booker@cal1-external.test";
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Counts what the route hands the (absent) first-fetch worker.
#[derive(Default)]
struct Kicks(Mutex<Vec<(i64, i64, String)>>);
impl SubscriptionKick for Kicks {
    fn kick(&self, subscription: i64, calendar: i64, url: String) {
        self.0.lock().unwrap().push((subscription, calendar, url));
    }
}
struct SharedKicks(Arc<Kicks>);
impl SubscriptionKick for SharedKicks {
    fn kick(&self, s: i64, c: i64, u: String) {
        self.0.kick(s, c, u)
    }
}

fn sha(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    A,
    B,
    Nobody,
}

struct Spec {
    method: &'static str,
    path: String,
    query: String,
    body: String,
    caller: Caller,
    first: bool,
    toggle_off: bool,
    sharing_defaults: bool,
}

const TOKEN_VERIFY: &str = "cal1-verify-token-one";
const TOKEN_VERIFY_UNI: &str = "cal1-verify-token-uni";
const TOKEN_CANCEL: &str = "cal1-cancel-token-one";

struct World {
    a: fixture::Account,
    b: fixture::Account,
    d: String,
    page_a: i64,
    page_off: i64,
    page_b: i64,
    sub_a: i64,
    sub_b: i64,
    cal_a: i64,
    cal_b: i64,
    room: i64,
    page_uni: i64,
    email_a: String,
    email_b: String,
    display: Option<String>,
}

fn spec(route: &str, label: &str, w: &World) -> Spec {
    let d = &w.d;
    let text = |s: &str| s.to_owned();
    let mut s = Spec {
        method: "GET",
        path: String::new(),
        query: String::new(),
        body: String::new(),
        caller: Caller::A,
        first: false,
        toggle_off: label == "toggle-off",
        sharing_defaults: false,
    };
    match route {
        "pages-list" => {
            s.path = "/api/booking/pages".into();
            if label == "cross-tenant" {
                s.caller = Caller::B;
            }
            if label == "invalid-input" {
                s.query = "?limit=-1&q=%00".into();
            }
        }
        "pages-put" => {
            s.method = "PUT";
            s.path = "/api/booking/pages".into();
            let new_page = r#"{"slug":"cal1-new-page","title":"New page","durationMinutes":45,"timezone":"Europe/Berlin"}"#;
            s.body = match label {
                "update" => format!(
                    r#"{{"id":"{}","title":"Renamed page","enabled":false}}"#,
                    w.page_a
                ),
                "cross-tenant" => format!(r#"{{"id":"{}","title":"Hijacked"}}"#, w.page_b),
                "invalid-input" => text("{\"slug\":"),
                "empty" => text(""),
                "slug-invalid" => text(r#"{"slug":"X","title":"t"}"#),
                "bad-id" => text(r#"{"id":"abc","title":"t"}"#),
                "scalar" => text("5"),
                "null-body" => text("null"),
                "duplicate-slug" => text(r#"{"slug":"cal1-a-page","title":"dup"}"#),
                "trailing" => text(&format!("{new_page} trailing")),
                "oversize" => format!(r#"{{"slug":"cal1-big","title":"{}"}}"#, "x".repeat(17000)),
                _ => text(new_page),
            };
            s.first = label == "repeat";
        }
        "pages-delete" => {
            s.method = "DELETE";
            s.path = "/api/booking/pages".into();
            s.query = match label {
                "invalid-input" => "".into(),
                "bad-id" => "?id=abc".into(),
                "cross-tenant" => format!("?id={}", w.page_b),
                _ => format!("?id={}", w.page_off),
            };
            s.first = label == "repeat";
        }
        "public-meta" => {
            s.caller = Caller::Nobody;
            let slug = match label {
                "unknown-slug" => "cal1-missing",
                "disabled" => "cal1-a-off",
                "folded" => "CAL1-A-PAGE",
                "suffix-quirk" => "slots",
                _ => "cal1-a-page",
            };
            s.path = format!("/api/public/booking/{slug}");
        }
        "public-slots" => {
            s.caller = Caller::Nobody;
            let slug = match label {
                "unknown-slug" => "cal1-missing",
                "disabled" => "cal1-a-off",
                _ => "cal1-a-page",
            };
            s.path = format!("/api/public/booking/{slug}/slots");
            s.query = match label {
                "invalid-input" => "".into(),
                "bad-date" => "?from=nope&to=2026-12-31".into(),
                "range" => format!("?from={d}&to=2030-01-01"),
                "reversed" => format!("?from=2030-01-02&to={d}"),
                _ => format!("?from={d}&to={d}"),
            };
        }
        "public-book" => {
            s.method = "POST";
            s.caller = Caller::Nobody;
            let slug = match label {
                "unknown-slug" => "cal1-missing",
                "disabled" => "cal1-a-off",
                "unicode-title" => "cal1-a-uni",
                _ => "cal1-a-page",
            };
            s.path = format!("/api/public/booking/{slug}/book");
            let start = format!("{d}T10:00:00Z");
            let full = |email: &str| {
                format!(
                    r#"{{"start":"{start}","email":"{email}","name":"Booker One","answers":{{"q1":"Roadmap","extra":"<x>"}}}}"#
                )
            };
            s.body = match label {
                "invalid-input" => text("{\"start\":"),
                "missing-answer" => text(&format!(
                    r#"{{"start":"{start}","email":"booker@cal1-external.test","name":"B","answers":{{}}}}"#
                )),
                "honeypot" => text(&format!(
                    r#"{{"start":"{start}","email":"bot@cal1-external.test","website":"http://spam.test","answers":{{"q1":"x"}}}}"#
                )),
                "oversize" => format!(r#"{{"start":"{start}","name":"{}"}}"#, "n".repeat(17000)),
                "fractional-comma" => {
                    text(&full("Booker@Cal1-External.test").replace("10:00:00Z", "10:00:00,00Z"))
                }
                "bad-start" => text(
                    r#"{"start":"tomorrow","email":"booker@cal1-external.test","name":"B","answers":{"q1":"x"}}"#,
                ),
                "no-answers-field" => text(&format!(
                    r#"{{"start":"{d}T11:00:00Z","email":"booker@cal1-external.test","name":"B"}}"#
                )),
                "null-name-folded" => text(&format!(
                    r#"{{"START":"{start}","Email":"booker@cal1-external.test","NAME":null,"answers":{{"q1":null}}}}"#
                )),
                "unparseable-email" => text(&full("weird..dots@cal1-external.test")),
                "type-error" => text(r#"{"start":5}"#),
                "unicode-title" => text(&full("booker@cal1-external.test")),
                _ => text(&full("Booker@Cal1-External.test")),
            };
            s.first = label == "repeat";
        }
        "public-confirm" => {
            s.method = "POST";
            s.path = "/api/public/booking/confirm".into();
            s.caller = Caller::Nobody;
            let token = if label == "unicode-title" {
                TOKEN_VERIFY_UNI
            } else {
                TOKEN_VERIFY
            };
            s.body = match label {
                "invalid-input" => text("[1,2]"),
                "unknown-token" => text(r#"{"token":"nope"}"#),
                _ => text(&format!(r#"{{"token":"{token}"}}"#)),
            };
            s.first = label == "repeat";
        }
        "public-cancel" => {
            s.method = "POST";
            s.path = "/api/public/booking/cancel".into();
            s.caller = Caller::Nobody;
            s.body = match label {
                "invalid-input" => text("{"),
                "unknown-token" => text(r#"{"token":"nope"}"#),
                _ => text(&format!(r#"{{"token":"{TOKEN_CANCEL}"}}"#)),
            };
            s.first = label == "repeat";
        }
        "free-busy" => {
            s.method = "POST";
            s.path = "/api/calendar/free-busy".into();
            let window = format!(r#""start":"{d}T00:00:00Z","end":"{d}T23:59:59Z""#);
            let own = format!(r#"{{"user_ids":[{}],{window}}}"#, w.cal_a);
            s.body = match label {
                "cross-tenant" => {
                    s.sharing_defaults = true;
                    format!(r#"{{"user_ids":[{}],{window}}}"#, w.cal_b)
                }
                "open-by-default" => {
                    format!(r#"{{"user_ids":[{}],{window}}}"#, w.cal_b)
                }
                "rooms" => {
                    format!(
                        r#"{{"user_ids":[{},0],"room_ids":[{}],{window}}}"#,
                        w.cal_a, w.room
                    )
                }
                "unknown-ids" => text(&format!(r#"{{"user_ids":[1],{window}}}"#)),
                "invalid-input" => text("{"),
                "no-entities" => text(&format!(r#"{{{window}}}"#)),
                "too-many" => {
                    let ids: Vec<String> = (1..=101).map(|n| n.to_string()).collect();

                    format!(r#"{{"user_ids":[{}],{window}}}"#, ids.join(","))
                }
                "missing-start" => text(r#"{"user_ids":[1],"end":"2030-01-01T00:00:00Z"}"#),
                "missing-end" => text(r#"{"user_ids":[1],"start":"2030-01-01T00:00:00Z"}"#),
                "bad-start" => {
                    text(r#"{"user_ids":[1],"start":"soon","end":"2030-01-01T00:00:00Z"}"#)
                }
                "bad-end" => text(
                    r#"{"user_ids":[1],"start":"2030-01-01T00:00:00Z","end":"2030-13-01T00:00:00Z"}"#,
                ),
                "end-day" => text(
                    r#"{"user_ids":[1],"start":"2030-01-01T00:00:00Z","end":"2030-02-30T00:00:00Z"}"#,
                ),
                "extra-text" => text(
                    r#"{"user_ids":[1],"start":"2100-01-01T00:00:00Zjunk","end":"2101-01-01T00:00:00Z"}"#,
                ),
                "reversed" => text(
                    r#"{"user_ids":[1],"start":"2030-01-02T00:00:00Z","end":"2030-01-01T00:00:00Z"}"#,
                ),
                "window" => text(
                    r#"{"user_ids":[1],"start":"2100-01-01T00:00:00Z","end":"2101-06-01T00:00:00Z"}"#,
                ),
                "type-error" => text(r#"{"user_ids":["a"]}"#),
                "fractional-offset" => text(&format!(
                    r#"{{"user_ids":[{}],"start":"{d}T01:00:00.5+01:00","end":"{d}T23:59:59,25-02:30"}}"#,
                    w.cal_a
                )),
                "fractional-strict" => text(&format!(
                    r#"{{"user_ids":[{}],"start":"{d}T01:00:00.5+01:00","end":"{d}T23:59:59.25-02:30"}}"#,
                    w.cal_a
                )),
                _ => own,
            };
        }
        "subs-list" => {
            s.path = "/api/calendar/subscriptions".into();
            if label == "cross-tenant" {
                s.caller = Caller::B;
            }
            if label == "invalid-input" {
                s.query = "?limit=-1&q=%00".into();
            }
        }
        "subs-delete" => {
            s.method = "DELETE";
            let id = match label {
                "invalid-input" => "abc".to_string(),
                "cross-tenant" => w.sub_b.to_string(),
                "missing" => "999999999".into(),
                _ => w.sub_a.to_string(),
            };
            s.path = format!("/api/calendar/subscriptions/{id}");
            s.first = label == "repeat";
        }
        "subs-create" => {
            s.method = "POST";
            s.path = "/api/calendar/subscriptions".into();
            s.body = match label {
                "invalid-input" => text("{"),
                // Identity fields in the body name no one: the row is the caller's.
                "cross-tenant" => text(&format!(
                    r#"{{"url":"https://feeds.example.org/c.ics","name":"Mine","user_id":1,"calendar_id":{},"calendarId":"{}"}}"#,
                    w.cal_a, w.cal_a
                )),
                "no-url" => text(r#"{"name":"x"}"#),
                "private-url" => text(r#"{"url":"http://127.0.0.1/cal.ics"}"#),
                "bad-scheme" => text(r#"{"url":"ftp://feeds.example.org/c.ics"}"#),
                "webcal" => text(
                    r#"{"url":"  webcal://feeds.example.org/c.ics?a=1&b=2 ","name":"  <My> feed  "}"#,
                ),
                "long-name" => text(&format!(
                    r#"{{"url":"https://feeds.example.org/c.ics","name":"{}"}}"#,
                    "n".repeat(250)
                )),
                _ => text(r#"{"url":"https://feeds.example.org/c.ics","name":"Team"}"#),
            };
            if label == "cross-tenant" {
                s.caller = Caller::B;
            }
            s.first = label == "repeat";
        }
        other => panic!("unknown F17 route {other}"),
    }
    s
}
pub async fn run(route: &str, label: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(route, label, fault).await
}

fn day_after_next_monday() -> String {
    let mut day = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(10 * 24))
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date();
    while day.weekday() != jiff::civil::Weekday::Monday {
        day = day.tomorrow().unwrap();
    }
    day.strftime("%Y-%m-%d").to_string()
}

async fn run_inner(route: &str, label: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("cal1-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM booking_pages WHERE slug LIKE 'cal1-%'")
        .await?;
    let a = fixture::account(&owner, "cal1-owner").await?;
    let b = fixture::account(&owner, "cal1-other").await?;
    let identity = |user: i64| {
        let owner = &owner;
        async move {
            owner
                .query_one("SELECT email,display_name FROM users WHERE id=$1", &[&user])
                .await
        }
    };
    let actor = identity(a.user).await?;
    let email_a = actor.get(0);
    let display = actor.get(1);
    let email_b = identity(b.user).await?.get(0);
    let d = day_after_next_monday();
    let one = |sql: String| {
        let owner = &owner;
        async move { Ok::<i64, BoxError>(owner.query_one(sql.as_str(), &[]).await?.get(0)) }
    };
    // Keep newly allocated IDs distinct from fixed fixture rows and from
    // the other table in a subscription/calendar pair.
    for (n, sequence) in [
        "booking_pages",
        "calendars",
        "calendar_events",
        "booking_requests",
        "calendar_subscriptions",
    ]
    .into_iter()
    .enumerate()
    {
        let floor = 960000 + n * 10000;
        owner.batch_execute(&format!("SELECT setval(pg_get_serial_sequence('{sequence}','id'), greatest({floor}, (SELECT last_value FROM {sequence}_id_seq)))")).await?;
    }
    let cal_a = one(format!("INSERT INTO calendars(id,mailbox_id,name,color,is_default) VALUES(952001,{},'cal1-a-default','#111111',true) RETURNING id", a.mailbox)).await?;
    let cal_b = one(format!("INSERT INTO calendars(id,mailbox_id,name,color,is_default) VALUES(952002,{},'cal1-b-default','#222222',true) RETURNING id", b.mailbox)).await?;
    let room = one(format!("INSERT INTO calendars(id,mailbox_id,name,color,resource_type) VALUES(952003,{},'cal1-room','#333333','room') RETURNING id", a.mailbox)).await?;
    let availability = r#"[{"dow":1,"start":"09:00","end":"12:00"}]"#;
    let page = |id: i64, mailbox: i64, slug: &str, title: &str, enabled: bool| {
        format!("INSERT INTO booking_pages(id,mailbox_id,slug,title,description,duration_minutes,min_notice_minutes,max_advance_days,availability,questions,enabled) VALUES({id},{mailbox},'{slug}','{title}','desc',60,0,365,'{availability}','[{{\"id\":\"q1\",\"label\":\"Topic\",\"required\":true}}]',{enabled}) RETURNING id")
    };
    let page_a = one(page(951001, a.mailbox, "cal1-a-page", "Intro call", true)).await?;
    let page_off = one(page(951002, a.mailbox, "cal1-a-off", "Hidden call", false)).await?;
    let page_b = one(page(951003, b.mailbox, "cal1-b-page", "Other call", true)).await?;
    let page_uni = one(page(
        951004,
        a.mailbox,
        "cal1-a-uni",
        "Caf\u{e9} chat \u{2615}",
        true,
    ))
    .await?;
    let sub = |id: i64, user: i64, mailbox: i64, name: &str, url: &str| {
        format!("WITH c AS (INSERT INTO calendars(id,mailbox_id,name,color) VALUES({id}-954001+953001,{mailbox},'{name}','#6366f1') RETURNING id) INSERT INTO calendar_subscriptions(id,user_id,calendar_id,url,last_fetch_at,last_status) OVERRIDING SYSTEM VALUE SELECT {id},{user},id,'{url}','2026-10-01T00:00:00Z','ok' FROM c RETURNING id")
    };
    let sub_a = one(sub(
        954001,
        a.user,
        a.mailbox,
        "cal1-sub-a",
        "https://feeds.example.org/a.ics",
    ))
    .await?;
    let sub_b = one(sub(
        954002,
        b.user,
        b.mailbox,
        "cal1-sub-b",
        "https://feeds.example.org/b.ics",
    ))
    .await?;
    let w = World {
        a: a.clone(),
        b: b.clone(),
        d: d.clone(),
        page_a,
        page_off,
        page_b,
        sub_a,
        sub_b,
        cal_a,
        cal_b,
        room,
        page_uni,
        email_a,
        email_b,
        display,
    };
    let spec = spec(route, label, &w);

    // Seeds that depend on the route.
    let a_email: String = owner
        .query_one("SELECT email FROM mailboxes WHERE id=$1", &[&a.mailbox])
        .await?
        .get(0);
    let pending = |token: &str, slot: &str, page: i64, mailbox: i64| {
        format!("INSERT INTO booking_requests(page_id,mailbox_id,booker_email,booker_name,slot_start,slot_end,status,verify_token_hash,verify_expires_at) VALUES({page},{mailbox},'booker@cal1-external.test','Booker One','{d}T{slot}Z','{d}T{slot}Z'::timestamptz+interval '1 hour','pending','{}',now()+interval '1 day')", sha(token))
    };
    if route == "public-confirm"
        && label != "unknown-token"
        && label != "invalid-input"
        && label != "toggle-off"
    {
        let (token, page) = if label == "unicode-title" {
            (TOKEN_VERIFY_UNI, page_uni)
        } else {
            (TOKEN_VERIFY, page_a)
        };
        owner
            .batch_execute(&pending(token, "10:00:00", page, a.mailbox))
            .await?;
    }
    if route == "public-cancel"
        && label != "unknown-token"
        && label != "invalid-input"
        && label != "toggle-off"
    {
        owner.batch_execute(&format!("INSERT INTO booking_requests(page_id,mailbox_id,booker_email,booker_name,slot_start,slot_end,status,verify_token_hash,verify_expires_at,cancel_token_hash) VALUES({page_a},{},'booker@cal1-external.test','Booker One','{d}T10:00:00Z','{d}T11:00:00Z','confirmed','used:x',now()+interval '1 day','{}')", a.mailbox, sha(TOKEN_CANCEL))).await?;
        let event = one(format!("INSERT INTO calendar_events(calendar_id,uid,title,start_at,end_at,is_meeting,organizer_email) VALUES({cal_a},'cal1-booked@x','Intro call — Booker One','{d}T10:00:00Z','{d}T11:00:00Z',true,'{a_email}') RETURNING id")).await?;
        owner
            .batch_execute(&format!(
                "UPDATE booking_requests SET event_id={event} WHERE cancel_token_hash='{}'",
                sha(TOKEN_CANCEL)
            ))
            .await?;
    }
    if route == "free-busy" {
        for (cal, uid, title) in [
            (cal_a, "cal1-busy-a@x", "A busy"),
            (cal_b, "cal1-busy-b@x", "B busy"),
            (room, "cal1-busy-room@x", "Room busy"),
        ] {
            owner.batch_execute(&format!("INSERT INTO calendar_events(calendar_id,uid,title,start_at,end_at) VALUES({cal},'{uid}','{title}','{d}T10:00:00Z','{d}T11:30:00Z')")).await?;
        }
    }
    let originals: Vec<(String, bool)> = owner
        .query("SELECT key, enabled FROM feature_toggles WHERE key IN ('feature.booking_pages','feature.caldav','sharing.defaults')", &[])
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let set_toggle = |key: &'static str, on: bool| {
        let owner = &owner;
        async move {
            owner.execute("INSERT INTO feature_toggles(key,enabled,description) VALUES($1,$2,'booking HTTP test') ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled", &[&key, &on]).await
        }
    };
    set_toggle("feature.booking_pages", !spec.toggle_off).await?;
    if route == "free-busy" {
        set_toggle("feature.caldav", !spec.toggle_off).await?;
    }
    set_toggle("sharing.defaults", spec.sharing_defaults).await?;
    let queue_before: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM outbound_queue", &[])
        .await?
        .get(0);
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F17'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let saved = fault_plant(&owner, fault).await?;
    let kicks = Arc::new(Kicks::default());
    let result = async {
        let (s3, captures) = mail::endpoint().await;
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = common::patient_worker(db.worker_dsn(), 4)?
            .with_audit_keys("22".repeat(32), String::new());
        let route_impl = CalendarRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            queue: Some(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)?),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            store: Some(Arc::new(
                setjoin_worker_adapters::recovery_worker::S3Store::new(
                    &format!("http://{s3}"),
                    "mailblobs",
                    "test-access",
                    "test-secret",
                )?,
            )),
            public_base: "https://mail.test".into(),
            kick: Some(Arc::new(SharedKicks(kicks.clone()))),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(route_impl),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let token_for = |caller: Caller| match caller {
            Caller::A => Some(common::recovery_token(a.user)),
            Caller::B => Some(common::recovery_token(b.user)),
            Caller::Nobody => None,
        };
        let send = |caller| {
            let token = token_for(caller);
            let uri = format!("{}{}", spec.path, spec.query);
            let body = spec.body.clone();
            let method = spec.method;
            async move {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", REQUEST_ID);
                if let Some(token) = token {
                    request = request.header("authorization", format!("Bearer {token}"));
                }
                Ok::<_, BoxError>(
                    Reply::read(common::send(address, request.body(common::full(body))?).await)
                        .await,
                )
            }
        };
        let mut commands = Vec::new();
        let mut expected_kicks = Vec::new();
        let mut expected = w.snapshot(&owner).await?;
        for attempt in 0..=usize::from(spec.first) {
            let case = if spec.first && attempt == 0 {
                "success"
            } else {
                label
            };
            let mut calendar = db.listen(&format!("calendar:{}", a.mailbox)).await?;
            let mut other_calendar = db.listen(&format!("calendar:{}", b.mailbox)).await?;
            let mut bells = db.listen("sync").await?;
            let mark: i64 = owner
                .query_one("SELECT coalesce(max(id),0) FROM outbound_queue", &[])
                .await?
                .get(0);
            let start = clock(&owner).await?;
            let reply = send(spec.caller).await?;
            if fault == Some("no-tenant-filter") {
                let other = send(Caller::B).await?;
                other.json(REQUEST_ID, 200, &w.pages(&expected, true)?, &[])?;
            }
            let refused = expected::refused(&reply, &spec.path, route, case)?;
            let mail_count = match (route, refused, case) {
                ("public-confirm", false, _) => 2,
                ("public-book", false, "honeypot") => 0,
                ("public-book", false, _) => 1,
                _ => 0,
            };
            if mail_count > 0 {
                mail::settle(&owner, mark, mail_count).await?;
            }
            let window = Window(start, clock(&owner).await?);
            let after = w.snapshot(&owner).await?;
            let mut changes = effects::Changes::default();
            if !refused {
                let call = effects::Call {
                    w: &w,
                    route,
                    case,
                    fault,
                    window: &window,
                    after: &after,
                };
                call.verify(&reply, &mut expected, &mut changes)?;
            } else if route == "subs-delete"
                && matches!(case, "missing" | "cross-tenant" | "repeat")
            {
                // A scoped delete that matched no row still committed.
                changes.receipt = Some("subscription_delete");
            }
            mail::verify(&owner, &captures, mark, &w, &window, mail_count, &expected).await?;
            check::same("calendar", &expected, &after)?;
            expected_kicks.extend(changes.kick);
            if expected_kicks != *kicks.0.lock().unwrap() {
                return Err("wrong first-fetch subscription jobs".into());
            }
            commands.extend(changes.receipt);
            let written=owner.query("SELECT command FROM rust_operation_receipts WHERE family='F17' AND operation_id::text<>ALL($1) ORDER BY committed_at",&[&receipts]).await?.into_iter().map(|r|r.get::<_,String>(0)).collect::<Vec<_>>();
            if written != commands {
                return Err("unexpected calendar receipt commands".into());
            }
            audits(&owner, audit_start, &window, vec![]).await?;
            notices(&owner, &mut calendar, changes.events).await?;
            notices(&owner, &mut other_calendar, vec![]).await?;
            if changes.bells != bells.drain(&owner).await? {
                return Err("wrong Calendar sync notifications".into());
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(metrics).await,
        )?) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    fault_restore(&owner, saved).await?;
    for (key, enabled) in &originals {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[key, enabled],
            )
            .await?;
    }
    for key in [
        "feature.booking_pages",
        "feature.caldav",
        "sharing.defaults",
    ] {
        if !originals.iter().any(|(k, _)| k == key) {
            owner
                .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await?;
        }
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F17' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .batch_execute(&format!(
            "DELETE FROM outbound_queue WHERE id>{queue_before};\
         DELETE FROM calendar_subscriptions WHERE user_id IN ({},{});\
         DELETE FROM booking_requests WHERE mailbox_id IN ({},{});\
         DELETE FROM booking_pages WHERE mailbox_id IN ({},{});\
         DELETE FROM calendars WHERE id={room} OR mailbox_id IN ({},{});",
            a.user, b.user, a.mailbox, b.mailbox, a.mailbox, b.mailbox, a.mailbox, b.mailbox
        ))
        .await?;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE channel='sync' AND payload IN ($1,$2)",
            &[
                &format!("mailbox:{}:0:Calendar", a.mailbox),
                &format!("mailbox:{}:0:Calendar", b.mailbox),
            ],
        )
        .await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}

/// Exercise the actual notification and state-change boundaries in a disposable clone.
async fn fault_plant(
    c: &tokio_postgres::Client,
    fault: Option<&str>,
) -> Result<Vec<(String, String)>, BoxError> {
    let mut saved = vec![];
    let functions = match fault {
        Some("no-notify") => vec![("app_notify(text,text)", "CREATE OR REPLACE FUNCTION app_notify(p_channel TEXT, p_payload TEXT) RETURNS VOID AS $$ BEGIN RETURN; END; $$ LANGUAGE plpgsql")],
        _ => vec![],
    };
    for (signature, replacement) in functions {
        let definition: String = c
            .query_one(
                &format!("SELECT pg_get_functiondef('{signature}'::regprocedure)"),
                &[],
            )
            .await?
            .get(0);
        saved.push((signature.to_owned(), definition));
        c.batch_execute(replacement).await?;
    }
    if fault == Some("double-bump") {
        c.batch_execute("CREATE OR REPLACE FUNCTION cal1_double_bump() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF NEW.jmap_state > OLD.jmap_state THEN NEW.jmap_state := NEW.jmap_state + 1; END IF; RETURN NEW; END $f$; CREATE TRIGGER cal1_double_bump BEFORE UPDATE ON calendars FOR EACH ROW EXECUTE FUNCTION cal1_double_bump()").await?;
        saved.push(("trigger".into(), String::new()));
    }
    Ok(saved)
}

async fn fault_restore(
    c: &tokio_postgres::Client,
    saved: Vec<(String, String)>,
) -> Result<(), BoxError> {
    for (signature, definition) in saved {
        if signature == "trigger" {
            c.batch_execute("DROP TRIGGER IF EXISTS cal1_double_bump ON calendars; DROP FUNCTION IF EXISTS cal1_double_bump()").await?;
        } else {
            c.batch_execute(&definition).await?;
        }
    }
    Ok(())
}
