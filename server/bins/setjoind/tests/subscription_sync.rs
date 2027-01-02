//! Poll due calendar feeds and exercise the immediate refresh path.
//! A local iCalendar server captures requests, validators and redirects.
mod common;
use common::BoxError;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::subscription_sync::SubscriptionSync;
use setjoin_pg::WorkerPool;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const CAL: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//gofree//EN\r\n";

fn wrap(body: &str) -> Vec<u8> {
    format!("{CAL}{body}END:VCALENDAR\r\n").into_bytes()
}

fn ok_feed() -> Vec<u8> {
    let mut feed = wrap(concat!(
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\nBEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n",
        "BEGIN:VEVENT\r\nUID:ok-utc\r\nDTSTART:20400101T090000Z\r\nDTEND:20400101T093000Z\r\nSUMMARY:Stand\\, up <b>&amp; \"q\"\r\nDESCRIPTION:line one\\nline two\\; with\r\n  a folded part\\\\\r\nLOCATION:Room 1\r\nSTATUS:TENTATIVE\r\nRRULE:FREQ=WEEKLY;BYDAY=MO\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-tz\r\nDTSTART;TZID=America/New_York:20400301T090000\r\nDTEND;TZID=America/New_York:20400301T100000\r\nSUMMARY:NY\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-gap\r\nDTSTART;TZID=America/New_York:20240310T023000\r\nDTEND;TZID=America/New_York:20240310T033000\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-overlap\r\nDTSTART;TZID=America/New_York:20241103T013000\r\nDTEND;TZID=America/New_York:20241103T023000\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-london\r\nDTSTART;TZID=Europe/London:20240701T120000\r\nDTEND;TZID=Europe/London:20240701T130000\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-kolkata\r\nDTSTART;TZID=Asia/Kolkata:20240701T120000\r\nDTEND;TZID=Asia/Kolkata:20240701T130000\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-unknown-tz\r\nDTSTART;TZID=Mars/Phobos:20240701T120000\r\nDTEND;TZID=../etc/passwd:20240701T130000\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-allday\r\nDTSTART;VALUE=DATE:20400704\r\nDTEND;VALUE=DATE:20400705\r\nSUMMARY:Holiday\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-offset\r\nDTSTART:20400101T090000-0500\r\nDTEND:20400101T100000+0530\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-frac\r\nDTSTART:20400101T090000.250Z\r\nDTEND;TZID=Europe/Paris:20400101T100000.5\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-bare\r\nDTSTART:20400101T090000\r\nDTEND:20400102T000000\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-leap-day\r\nDTSTART:20400228T090000Z\r\nDTEND:20400229T090000Z\r\nSUMMARY:Leap day\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-lower\r\nsummary:Lower summary\r\ndtstart:20400101T090000Z\r\nlocation:Lower place\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-alarm\r\nSUMMARY:With alarm\r\nBEGIN:VALARM\r\nSUMMARY:Alarm text\r\nACTION:DISPLAY\r\nEND:VALARM\r\nSTATUS: confirmed\r\nEND:VEVENT\r\n",
        "BEGIN:VTODO\r\nUID:ok-todo\r\nDUE;VALUE=DATE:20400101\r\nSTATUS:NEEDS-ACTION\r\nSUMMARY:Todo\r\nEND:VTODO\r\n",
        "BEGIN:VJOURNAL\r\nUID:ok-journal\r\nSUMMARY:Journal\r\nEND:VJOURNAL\r\n",
        "BEGIN:VEVENT\r\nUID:ok-bogus-status\r\nSTATUS:BOGUS\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-dup\r\nSUMMARY:first\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-dup\r\nSUMMARY:second\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-cancelled\r\nSTATUS:cancelled\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ok-untitled\r\nEND:VEVENT\r\n",
    ));
    // Non-ASCII UTF-8 and a line feed without a carriage return.
    let tail = b"BEGIN:VEVENT\nUID:ok-unicode\nSUMMARY:caf\xc3\xa9 \xe2\x82\xac\nLOCATION:\xf0\x9f\x98\x80 ok\nEND:VEVENT\n";
    feed.truncate(feed.len() - "END:VCALENDAR\r\n".len());
    feed.extend_from_slice(tail);
    feed.extend_from_slice(b"END:VCALENDAR\r\n");
    feed
}

fn small(uid: &str, title: &str) -> Vec<u8> {
    wrap(&format!(
        "BEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{title}\r\nDTSTART:20400101T090000Z\r\nDTEND:20400101T100000Z\r\nEND:VEVENT\r\n"
    ))
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, Vec<u8>)>,
    body: Vec<u8>,
}

fn reply(status: u16, body: Vec<u8>) -> Reply {
    Reply {
        status,
        headers: vec![("Content-Type", b"text/calendar".to_vec())],
        body,
    }
}

fn redirect(status: u16, location: Option<&str>) -> Reply {
    let mut r = reply(status, Vec::new());
    if let Some(l) = location {
        r.headers.push(("Location", l.as_bytes().to_vec()));
    }
    r
}

fn exact_size() -> Vec<u8> {
    let mut feed = small("exact", "At the limit");
    feed.truncate(feed.len() - "END:VCALENDAR\r\n".len());
    let fill = (5usize << 20) - feed.len() - "END:VCALENDAR\r\n".len();
    // Lines of 1000 bytes; the last one absorbs the remainder.
    let (lines, rest) = (fill / 1000, fill % 1000);
    for n in 0..lines {
        let size = if n + 1 == lines { 1000 + rest } else { 1000 };
        feed.extend_from_slice(b"X-P:");
        feed.extend(std::iter::repeat_n(b'p', size - 6));
        feed.extend_from_slice(b"\r\n");
    }
    feed.extend_from_slice(b"END:VCALENDAR\r\n");
    assert_eq!(feed.len(), 5 << 20);
    feed
}

fn route(path: &str, port: u16) -> Reply {
    let validators = |mut r: Reply| {
        r.headers.push(("ETag", b"\"v-ok\"".to_vec()));
        r.headers
            .push(("Last-Modified", b"Wed, 01 Jan 2040 00:00:00 GMT".to_vec()));
        r
    };
    let bad_endpoint = |dates: &str| {
        let body = format!(
            "BEGIN:VEVENT\r\nUID:valid\r\nSUMMARY:Must not replace snapshot\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:ok-bad-dates\r\n{dates}\r\nSUMMARY:Bad dates\r\nEND:VEVENT\r\n"
        );
        validators(reply(200, wrap(&body)))
    };
    match path {
        "/ok" => validators(reply(200, ok_feed())),
        "/bare-end" => bad_endpoint("DTSTART:20400101T090000\r\nDTEND:20400102"),
        "/bad-month" => bad_endpoint("DTSTART:20401301T090000Z"),
        "/bad-day" => bad_endpoint("DTSTART:20400228T090000Z\r\nDTEND:20400230T090000Z"),
        "/update" => validators(reply(
            200,
            wrap("BEGIN:VEVENT\r\nUID:u-keep\r\nSUMMARY:New title\r\nDTSTART:20400501T090000Z\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:u-new\r\nSUMMARY:Brand new\r\nEND:VEVENT\r\n"),
        )),
        "/partial" => validators(reply(
            200,
            wrap("BEGIN:VEVENT\r\nSUMMARY:no uid\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:p-good\r\nSUMMARY:Good\r\nEND:VEVENT\r\n"),
        )),
        "/bad-exdate" => validators(reply(200, wrap(
            "BEGIN:VEVENT\r\nUID:bad\r\nDTSTART:20400101T090000Z\r\nRRULE:FREQ=DAILY;COUNT=4\r\nEXDATE:20400102T090000Z,broken\r\nEND:VEVENT\r\n",
        ))),
        "/bad-role" => validators(reply(200, wrap(concat!(
            "BEGIN:VEVENT\r\nUID:valid\r\nSUMMARY:Must not replace snapshot\r\nEND:VEVENT\r\n",
            "BEGIN:VEVENT\r\nUID:bad\r\nATTENDEE;ROLE=REQ-\r\n  PARTICIPANT:mailto:guest@example.test\r\nEND:VEVENT\r\n"
        )))),
        "/bad-slot" => validators(reply(200, wrap(concat!(
            "BEGIN:VEVENT\r\nUID:series\r\nDTSTART:20400101T090000Z\r\nRRULE:FREQ=DAILY;COUNT=4\r\nEND:VEVENT\r\n",
            "BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID:20400102T090000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n",
            "BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID:20400102T100000+0100\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n"
        )))),
        "/orphan" => validators(reply(200, wrap(
            "BEGIN:VEVENT\r\nUID:absent\r\nRECURRENCE-ID:20400102T090000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n",
        ))),
        "/wrapped-garbage" => validators(reply(200, wrap("<html>no calendar</html>\r\n"))),
        "/bad-move" => validators(reply(200, wrap(concat!(
            "BEGIN:VEVENT\r\nUID:aaa\r\nSUMMARY:must roll back\r\nEND:VEVENT\r\n",
            "BEGIN:VEVENT\r\nUID:series\r\nDTSTART:20400101T090000Z\r\nDTEND:20400101T100000Z\r\nRRULE:FREQ=DAILY;COUNT=4\r\nEND:VEVENT\r\n",
            "BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID:20400102T090000Z\r\nDTSTART:20400105T110000Z\r\nDTEND:20400105T100000Z\r\nEND:VEVENT\r\n"
        )))),
        "/allbad" => reply(
            200,
            wrap("BEGIN:VEVENT\r\nSUMMARY:a\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nSUMMARY:b\r\nEND:VEVENT\r\n"),
        ),
        "/empty" => reply(200, wrap("")),
        "/invalid-utf8" => {
            let mut feed = ok_feed();
            feed.splice(CAL.len()..CAL.len(), b"X-NAME:caf\xe9 \xe2\x82\r\n".iter().copied());
            reply(200,feed)
        }
        "/incomplete-event" => reply(200,wrap("BEGIN:VEVENT\r\nUID:lost\r\n")),
        "/truncated" => reply(200, format!("{CAL}BEGIN:VEVENT\r\nUID:lost\r\n").into_bytes()),
        "/garbage" => reply(200, b"<html>not a calendar</html>".to_vec()),
        "/nm" => redirect(304, None),
        "/gone" => reply(404, b"gone".to_vec()),
        "/error500" => reply(500, b"boom".to_vec()),
        "/redir" => redirect(302, Some("/ok2")),
        "/redir301" => redirect(301, Some(&format!("http://localhost:{}/ok2", port))),
        "/ok2" => reply(200, small("redir-ok", "Followed")),
        "/redir-loop" => redirect(302, Some("/redir-loop")),
        "/redir-chain5" => redirect(302, Some("/chain4")),
        "/chain4" => redirect(302, Some("/chain3")),
        "/chain3" => redirect(302, Some("/chain2")),
        "/chain2" => redirect(302, Some("/chain1")),
        "/chain1" => redirect(302, Some("/ok2")),
        "/redir-loopback" => redirect(302, Some(&format!("http://127.0.0.1:{}/ok2", port))),
        "/redir-private" => redirect(302, Some("http://169.254.169.254/latest/meta-data")),
        "/redir-noloc" => redirect(302, None),
        "/redir-scheme" => redirect(302, Some("ftp://localhost/x")),
        "/redir-webcal" => redirect(302, Some("webcal://example.org/x.ics")),
        "/big" => reply(200, {
            let mut b = small("big", "Too big");
            b.extend(std::iter::repeat_n(b'z',5 << 20));
            b
        }),
        "/exact" => reply(200, exact_size()),
        "/nul" => reply(
            200,
            wrap("BEGIN:VEVENT\r\nUID:nul-1\r\nDESCRIPTION:a\0b\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:nul-2\r\nEND:VEVENT\r\n"),
        ),
        "/bad-etag" => {
            let mut r = reply(200, small("bad-etag", "Bad validator"));
            r.headers.push(("ETag", b"\"caf\xe9\"".to_vec()));
            r
        }
        "/no-validators" => reply(200, small("plain", "No validators")),
        "/blank-etag" => {
            let mut r = reply(200, small("blank", "Blank validators"));
            r.headers.push(("ETag", Vec::new()));
            r
        }
        _ => reply(404, Vec::new()),
    }
}

type Log = Arc<Mutex<Vec<String>>>;

async fn serve(listener: TcpListener, log: Log) {
    let port = listener.local_addr().unwrap().port();
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let log = log.clone();
        tokio::spawn(async move {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match socket.read(&mut byte).await {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let mut lines = text.split("\r\n");
            let request = lines.next().unwrap_or_default().to_owned();
            let path = request.split(' ').nth(1).unwrap_or("/").to_owned();
            let mut seen = Vec::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let k = k.trim().to_ascii_lowercase();
                    if matches!(
                        k.as_str(),
                        "if-none-match" | "if-modified-since" | "user-agent" | "accept"
                    ) {
                        seen.push(format!("{k}={}", v.trim()));
                    }
                }
            }
            seen.sort();
            log.lock().unwrap().push(
                format!("{} :: {}", request.split(' ').next().unwrap_or(""), path)
                    + " :: "
                    + &seen.join(" | "),
            );
            let r = route(path.split('?').next().unwrap_or("/"), port);
            let mut out = format!(
                "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                r.status,
                r.body.len()
            )
            .into_bytes();
            for (k, v) in &r.headers {
                out.extend_from_slice(k.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(v);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"\r\n");
            let _ = socket.write_all(&out).await;
            let _ = socket.write_all(&r.body).await;
            let _ = socket.shutdown().await;
        });
    }
}

struct Seed {
    sub: i64,
    cal: i64,
    url: String,
    name: String,
    validators: bool,
    fetched: Option<String>,
    interval: i32,
    existing: Vec<String>,
}

struct World {
    account: fixture::Account,
    subs: Vec<Seed>,
}

struct Poll {
    last_fetch_age_minutes: Option<i32>,
    interval: i32,
}

impl Poll {
    fn every_fifteen(age: Option<i32>) -> Self {
        Self {
            last_fetch_age_minutes: age,
            interval: 15,
        }
    }
}

type SeedEvents<'a> = &'a [(&'a str, &'a str)];

async fn seed_sub(
    owner: &tokio_postgres::Client,
    account: &fixture::Account,
    name: &str,
    url: &str,
    poll: Poll,
    validators: bool,
    events: SeedEvents<'_>,
) -> Result<Seed, BoxError> {
    let cal: i64 = owner
        .query_one(
            "INSERT INTO calendars(mailbox_id,name,color) VALUES($1,$2,'#6366f1') RETURNING id",
            &[&account.mailbox, &name],
        )
        .await?
        .get(0);
    let etag = validators.then_some("\"v-old\"");
    let modified = validators.then_some("Tue, 31 Dec 2039 00:00:00 GMT");
    let sub: i64 = owner
        .query_one(
            "INSERT INTO calendar_subscriptions(user_id,calendar_id,url,etag,last_modified,
                                             refresh_interval_minutes,last_fetch_at)
         VALUES($1,$2,$3,$4,$5,$6,now() - $7::int * interval '1 minute') RETURNING id",
            &[
                &account.user,
                &cal,
                &url,
                &etag,
                &modified,
                &poll.interval,
                &poll.last_fetch_age_minutes,
            ],
        )
        .await?
        .get(0);
    for (uid, title) in events {
        owner.execute(
            "INSERT INTO calendar_events(calendar_id,uid,title,description,start_at,end_at,status)
             VALUES($1,$2,$3,'old description','2030-01-01T09:00:00Z','2030-01-01T10:00:00Z','tentative')",
            &[&cal,&uid,&title],
        ).await?;
    }
    Ok(Seed {
        sub,
        cal,
        url: url.to_owned(),
        name: name.to_owned(),
        validators,
        interval: poll.interval,
        fetched: owner
            .query_one(
                "SELECT last_fetch_at::text FROM calendar_subscriptions WHERE id=$1",
                &[&sub],
            )
            .await?
            .get(0),
        existing: original_events(owner, cal).await?,
    })
}

async fn clean(owner: &tokio_postgres::Client) -> Result<(), BoxError> {
    // The due-poll sees every subscription: leave only this test's rows.
    owner
        .batch_execute(
            "DELETE FROM calendars WHERE id IN (SELECT calendar_id FROM calendar_subscriptions)",
        )
        .await?;
    Ok(())
}

async fn seed_tick(owner: &tokio_postgres::Client, p: u16) -> Result<World, BoxError> {
    clean(owner).await?;
    let account = fixture::account(owner, "gofree-sync").await?;
    let u = |path: &str| format!("http://localhost:{p}{path}");
    let mut subs = Vec::new();
    // (path, stale validators, pre-existing events). Each row gets its own age so the
    // due-poll order does not depend on heap order; the first is never fetched (NULL).
    let scenarios: &[(&str, bool, SeedEvents<'_>)] = &[
        ("/ok", false, &[]),
        ("/partial", true, &[("prior", "Partial must preserve")]),
        ("/allbad", false, &[("ab-1", "Untouched")]),
        ("/garbage", false, &[("g-1", "One"), ("g-2", "Two")]),
        ("/gone", false, &[("gone-1", "Untouched")]),
        ("/redir", false, &[]),
        ("/redir-loop", false, &[]),
        ("/redir-chain5", false, &[]),
        ("/redir-loopback", false, &[]),
        ("/redir-private", false, &[]),
        ("/redir-noloc", false, &[]),
        ("/redir-scheme", false, &[]),
        ("/big", false, &[]),
        ("/exact", false, &[]),
        (
            "/update",
            true,
            &[("u-keep", "Old title"), ("u-gone", "Going away")],
        ),
        ("/nm", true, &[("nm-1", "Kept")]),
        ("/nul", false, &[("nul-old", "Survives")]),
        ("/bad-etag", false, &[("be-old", "Survives")]),
        ("/no-validators", true, &[]),
    ];
    for (n, (path, validators, events)) in scenarios.iter().enumerate() {
        let age = (n != 0).then_some((100 + n as i32) * 1440);
        subs.push(
            seed_sub(
                owner,
                &account,
                &format!("c{path}"),
                &u(path),
                Poll::every_fifteen(age),
                *validators,
                events,
            )
            .await?,
        );
    }
    // Due by age only (twenty minutes against a fifteen-minute interval); two that are not due.
    subs.push(
        seed_sub(
            owner,
            &account,
            "c/due-age",
            &u("/no-validators?due"),
            Poll::every_fifteen(Some(20)),
            false,
            &[],
        )
        .await?,
    );
    subs.push(
        seed_sub(
            owner,
            &account,
            "c/not-due-recent",
            &u("/ok"),
            Poll::every_fifteen(Some(1)),
            false,
            &[],
        )
        .await?,
    );
    subs.push(
        seed_sub(
            owner,
            &account,
            "c/not-due-long",
            &u("/ok"),
            Poll {
                last_fetch_age_minutes: Some(120),
                interval: 1440,
            },
            false,
            &[],
        )
        .await?,
    );
    Ok(World { account, subs })
}

#[derive(Debug)]
struct Event {
    title: String,
    description: String,
    location: Option<String>,
    day: bool,
    zone: Option<String>,
    rule: Option<String>,
    status: String,
    start: Option<String>,
    end: Option<String>,
}

type Events = std::collections::BTreeMap<String, Event>;
async fn events(owner: &tokio_postgres::Client, cal: i64) -> Result<Events, BoxError> {
    let mut events = Events::new();
    let rows = owner
        .query(
            "SELECT uid,title,description,location,all_day,timezone,rrule,status,
         to_char(start_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
         to_char(end_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
         FROM calendar_events WHERE calendar_id=$1",
            &[&cal],
        )
        .await?;
    for row in rows {
        let old = events.insert(
            row.get(0),
            Event {
                title: row.get(1),
                description: row.get(2),
                location: row.get(3),
                day: row.get(4),
                zone: row.get(5),
                rule: row.get(6),
                status: row.get(7),
                start: row.get(8),
                end: row.get(9),
            },
        );
        assert!(old.is_none(), "UID must be unique");
    }
    Ok(events)
}

fn fields(event: &Event, title: &str, status: &str, all_day: bool, zone: &str, location: &str) {
    assert_eq!(event.title, title);
    assert_eq!(event.status, status);
    assert_eq!(event.day, all_day);
    assert_eq!(event.zone.as_deref(), Some(zone));
    assert_eq!(event.location.as_deref(), Some(location));
}

fn times(event: &Event, start: Option<&str>, end: Option<&str>) {
    assert_eq!(event.start.as_deref(), start, "{} start", event.title);
    assert_eq!(event.end.as_deref(), end, "{} end", event.title);
}

fn check_calendar(events: &Events) {
    // Require every distinct UID from the fixture exactly once.
    let feed = ok_feed();
    let text = std::str::from_utf8(&feed).unwrap();
    let ids = text
        .lines()
        .filter_map(|line| line.strip_prefix("UID:"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(events.len(), ids.len());
    for uid in ids {
        let e = &events[uid];
        let name = uid.strip_prefix("ok-").unwrap();
        let title = match name {
            "utc" => "Stand, up <b>&amp; \"q\"",
            "tz" => "NY",
            "allday" => "Holiday",
            "leap-day" => "Leap day",
            "lower" => "Lower summary",
            "alarm" => "With alarm",
            "todo" => "Todo",
            "journal" => "Journal",
            "dup" => "second",
            "unicode" => "café €",
            _ => "Untitled",
        };
        let status = match name {
            "utc" => "tentative",
            "todo" => "needs-action",
            "cancelled" => "cancelled",
            _ => "confirmed",
        };
        let location = match name {
            "utc" => "Room 1",
            "lower" => "Lower place",
            "unicode" => "😀 ok",
            _ => "",
        };
        let zone = match name {
            "tz" | "gap" | "overlap" => "America/New_York",
            "london" => "Europe/London",
            "kolkata" => "Asia/Kolkata",
            "unknown-tz" => "Mars/Phobos",
            _ => "UTC",
        };
        fields(
            e,
            title,
            status,
            matches!(name, "todo" | "allday"),
            zone,
            location,
        );
        if name == "utc" {
            assert_eq!(e.description, "line one\nline two; with a folded part\\");
            assert_eq!(e.rule.as_deref(), Some("FREQ=WEEKLY;BYDAY=MO"));
        } else {
            assert!(e.description.is_empty());
            assert_eq!(e.rule.as_deref(), Some(""));
        }
        // Explicit offset instants keep the DST gap, overlap and unknown-zone
        // cases independent of the worker's calendar parser and timezone choice.
        let (start, end) = match name {
            "utc" => ("2040-01-01T09:00Z", "2040-01-01T09:30Z"),
            "tz" => ("2040-03-01T09:00-05:00", "2040-03-01T10:00-05:00"),
            "gap" => ("2024-03-10T02:30-05:00", "2024-03-10T03:30-04:00"),
            "overlap" => ("2024-11-03T01:30-04:00", "2024-11-03T02:30-05:00"),
            "london" => ("2024-07-01T12:00+01:00", "2024-07-01T13:00+01:00"),
            "kolkata" => ("2024-07-01T12:00+05:30", "2024-07-01T13:00+05:30"),
            "unknown-tz" => ("2024-07-01T12:00Z", "2024-07-01T13:00Z"),
            "allday" => ("2040-07-04T00:00Z", "2040-07-05T00:00Z"),
            "offset" => ("2040-01-01T09:00-05:00", "2040-01-01T10:00+05:30"),
            "frac" => ("2040-01-01T09:00Z", "2040-01-01T10:00+01:00"),
            "bare" => ("2040-01-01T09:00Z", "2040-01-02T00:00Z"),
            "leap-day" => ("2040-02-28T09:00Z", "2040-02-29T09:00Z"),
            "lower" => {
                times(e, Some("2040-01-01T09:00:00Z"), None);
                continue;
            }
            _ => {
                times(e, None, None);
                continue;
            }
        };
        let utc = |text: &str| text.parse::<jiff::Timestamp>().unwrap().to_string();
        times(e, Some(&utc(start)), Some(&utc(end)));
    }
}
fn imported(event: &Event, title: &str) {
    fields(event, title, "confirmed", false, "UTC", "");
    assert!(event.description.is_empty());
    assert_eq!(event.rule.as_deref(), Some(""));
}

fn check_imports(path: &str, events: &Events) {
    match path {
        "/ok" => check_calendar(events),
        "/empty" => assert!(events.is_empty(), "empty import removes obsolete events"),
        "/update" => {
            assert_eq!(events.len(), 2);
            imported(&events["u-new"], "Brand new");
            times(&events["u-new"], None, None);
            imported(&events["u-keep"], "New title");
            // An existing event keeps its original end if the feed omits DTEND.
            times(
                &events["u-keep"],
                Some("2040-05-01T09:00:00Z"),
                Some("2030-01-01T10:00:00Z"),
            );
        }
        _ => {
            let (uid, title) = match path {
                "/redir" | "/redir-chain5" => ("redir-ok", "Followed"),
                "/exact" => ("exact", "At the limit"),
                "/no-validators" => ("plain", "No validators"),
                _ => panic!("unexpected import {path}"),
            };
            assert_eq!(events.len(), 1);
            imported(&events[uid], title);
            times(
                &events[uid],
                Some("2040-01-01T09:00:00Z"),
                Some("2040-01-01T10:00:00Z"),
            );
        }
    }
}

async fn original_events(
    owner: &tokio_postgres::Client,
    cal: i64,
) -> Result<Vec<String>, BoxError> {
    Ok(owner
        .query(
            "SELECT to_jsonb(e)::text FROM calendar_events e WHERE calendar_id=$1 ORDER BY uid, recurrence_override",
            &[&cal],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect())
}

fn expect_get(path: &str, validators: bool) -> String {
    let conditional = if validators {
        "if-modified-since=Tue, 31 Dec 2039 00:00:00 GMT | if-none-match=\"v-old\" | "
    } else {
        ""
    };
    format!("GET :: {path} :: accept=text/calendar, */* | {conditional}user-agent=setjoin-calendarsync/1")
}

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Tick,
    Guarded,
    Kick,
    Cap,
}

async fn check_sync(
    owner: &tokio_postgres::Client,
    world: &World,
    log: &Log,
    started: &str,
    scenario: Scenario,
) -> Result<(), BoxError> {
    let mut calls = Vec::new();
    let unreachable = Some("couldn't reach that URL");
    for (index, seed) in world.subs.iter().enumerate() {
        let subscription=owner.query_one(
            "SELECT last_status,last_error,etag,last_modified,last_fetch_at IS NOT NULL AND last_fetch_at>=$2::text::timestamptz,calendar_id,user_id,url,
             last_fetch_at IS NOT DISTINCT FROM $3::text::timestamptz,refresh_interval_minutes
             FROM calendar_subscriptions WHERE id=$1",
            &[&seed.sub,&started,&seed.fetched]).await?;
        assert_eq!(subscription.get::<_, i64>(5), seed.cal);
        assert_eq!(subscription.get::<_, i64>(6), world.account.user);
        assert_eq!(subscription.get::<_, &str>(7), seed.url);
        assert_eq!(subscription.get::<_, i32>(9), seed.interval);
        let suffix = seed.url.splitn(4, '/').nth(3).unwrap();
        let route = format!("/{suffix}");
        let path = route.split('?').next().unwrap();
        let selected = match scenario {
            Scenario::Tick => !seed.name.starts_with("c/not-due-"),
            Scenario::Guarded => true,
            Scenario::Kick => seed.name == "kick",
            Scenario::Cap => index >= 4,
        };
        let claimed = selected && scenario != Scenario::Kick;
        assert_eq!(subscription.get::<_, bool>(4), claimed, "{}", seed.name);
        assert_eq!(subscription.get::<_, bool>(8), !claimed);
        let (status, error) = if !selected {
            ("pending", None)
        } else if scenario == Scenario::Guarded {
            ("error", unreachable)
        } else {
            calls.push(expect_get(
                &route,
                seed.validators && scenario != Scenario::Kick,
            ));
            match path {
                "/invalid-utf8" | "/garbage" | "/truncated" | "/incomplete-event"
                | "/bad-exdate" | "/bad-slot" | "/orphan" | "/wrapped-garbage" => {
                    ("error", Some("no events could be parsed (1 errors)"))
                }
                "/allbad" => ("error", Some("no events could be parsed (2 errors)")),
                "/partial" | "/bad-role" | "/bare-end" | "/bad-month" | "/bad-day" => (
                    "error",
                    Some("incomplete calendar — previous snapshot kept"),
                ),
                "/nul" | "/bad-etag" | "/bad-move" => {
                    ("error", Some("sync failed — will retry next cycle"))
                }
                "/redir-loop" => {
                    calls.extend((0..5).map(|_| expect_get(path, false)));
                    ("error", unreachable)
                }
                "/redir" | "/redir-chain5" => {
                    if path == "/redir-chain5" {
                        calls.extend(
                            (1..=4)
                                .rev()
                                .map(|i| expect_get(&format!("/chain{i}"), false)),
                        );
                    }
                    calls.push(expect_get("/ok2", false));
                    ("ok", None)
                }
                "/gone" | "/redir-loopback" | "/redir-private" | "/redir-noloc"
                | "/redir-scheme" | "/big" => ("error", unreachable),
                "/ok" | "/update" | "/nm" | "/empty" | "/no-validators" | "/exact" => ("ok", None),
                _ => panic!("unexpected due feed {path}"),
            }
        };
        assert_eq!(subscription.get::<_, &str>(0), status, "{}", seed.name);
        assert_eq!(
            subscription.get::<_, Option<&str>>(1),
            error,
            "{}",
            seed.name
        );
        let (etag, modified) = match (status, path) {
            ("ok", "/ok" | "/update") => (Some("\"v-ok\""), Some("Wed, 01 Jan 2040 00:00:00 GMT")),
            ("ok", "/nm") => (Some("\"v-old\""), Some("Tue, 31 Dec 2039 00:00:00 GMT")),
            ("error", _) if seed.validators => {
                (Some("\"v-old\""), Some("Tue, 31 Dec 2039 00:00:00 GMT"))
            }
            _ => (None, None),
        };
        assert_eq!(subscription.get::<_, Option<&str>>(2), etag);
        assert_eq!(subscription.get::<_, Option<&str>>(3), modified);
        if !selected || status == "error" || path == "/nm" {
            assert_eq!(
                original_events(owner, seed.cal).await?,
                seed.existing,
                "failed, skipped and unchanged feeds must leave the calendar intact"
            );
        } else {
            check_imports(path, &events(owner, seed.cal).await?);
        }
    }
    let mut received = log.lock().unwrap().clone();
    calls.sort();
    received.sort();
    assert_eq!(received, calls);
    Ok(())
}
async fn start(owner: &tokio_postgres::Client) -> Result<String, BoxError> {
    Ok(owner.query_one("SELECT now()::text", &[]).await?.get(0))
}

async fn fixture_server() -> Result<(u16, Log, tokio::task::JoinHandle<()>), BoxError> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let log: Log = Arc::default();
    let task = tokio::spawn(serve(listener, log.clone()));
    Ok((port, log, task))
}

// Do not use a sleep to order competing claims. Seeing a complete HTTP
// request proves the corresponding short claim transaction committed.
async fn hold_fetch(
    listener: &TcpListener,
    sync: &Arc<SubscriptionSync>,
    seed: &Seed,
) -> Result<(tokio::net::TcpStream, tokio::task::JoinHandle<()>), BoxError> {
    let (sync, id, cal, url) = (sync.clone(), seed.sub, seed.cal, seed.url.clone());
    let task = tokio::spawn(async move { sync.refresh_now(id, cal, url).await });
    let socket = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (mut socket, _) = listener.accept().await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await?);
        }
        Ok::<_, std::io::Error>(socket)
    })
    .await??;
    Ok((socket, task))
}

async fn release_fetch(
    pending: (tokio::net::TcpStream, tokio::task::JoinHandle<()>),
    etag: &str,
    body: &[u8],
) -> Result<(), BoxError> {
    let (mut socket, task) = pending;
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{etag}\"\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(headers.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.shutdown().await?;
    task.await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_sync_claims_preserve_series_across_replay_stale_fetch_and_delete(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "sync-race").await?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let seed = seed_sub(
        &owner,
        &account,
        "series",
        &format!("http://{}/series", listener.local_addr()?),
        Poll::every_fifteen(Some(0)),
        false,
        &[],
    )
    .await?;
    let sync = Arc::new(SubscriptionSync::unguarded_for_tests(WorkerPool::from_dsn(
        db.worker_dsn(),
        2,
    )?));
    let stale = hold_fetch(&listener, &sync, &seed).await?;
    let current = hold_fetch(&listener, &sync, &seed).await?;
    let series = wrap(concat!(
        "BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID:20400102T090000Z\r\nDTSTART:20400106T110000Z\r\nDTEND:20400106T120000Z\r\nSUMMARY:Moved\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:series\r\nDTSTART:20400101T090000Z\r\nDTEND:20400101T100000Z\r\nSUMMARY:Master\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEXDATE:20400104T090000Z\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID:20400103T090000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n"
    ));
    release_fetch(current, "current", &series).await?;
    let rows = owner.query(
        "SELECT title,etag,exdate=ARRAY['2040-01-02 09:00Z','2040-01-03 09:00Z','2040-01-04 09:00Z']::timestamptz[],
                recurrence_override='2040-01-02 09:00Z' AND start_at='2040-01-06 11:00Z'
           FROM calendar_events WHERE calendar_id=$1 AND uid='series' ORDER BY recurrence_override NULLS FIRST",
        &[&seed.cal],
    ).await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, &str>(0), "Master");
    assert!(rows[0].get::<_, bool>(2));
    assert_eq!(rows[1].get::<_, &str>(0), "Moved");
    assert!(rows[1].get::<_, bool>(3));
    assert!(rows.iter().all(|r| !r.get::<_, &str>(1).is_empty()));
    let saved = original_events(&owner, seed.cal).await?;
    let state =
        "SELECT c.jmap_state,s.etag,s.last_status,s.last_error FROM calendar_subscriptions s
                 JOIN calendars c ON c.id=s.calendar_id WHERE s.id=$1";
    let first = owner.query_one(state, &[&seed.sub]).await?;
    assert_eq!(first.get::<_, &str>(1), "\"current\"");
    release_fetch(stale, "stale", &wrap("")).await?;
    let after = owner.query_one(state, &[&seed.sub]).await?;
    assert_eq!(after.get::<_, &str>(1), "\"current\"");
    assert_eq!(after.get::<_, &str>(2), "ok");
    assert_eq!(after.get::<_, Option<&str>>(3), None);
    assert_eq!(original_events(&owner, seed.cal).await?, saved);
    let replay = hold_fetch(&listener, &sync, &seed).await?;
    release_fetch(replay, "replayed", &series).await?;
    let repeated = owner.query_one(state, &[&seed.sub]).await?;
    assert_eq!(repeated.get::<_, &str>(1), "\"replayed\"");
    assert_eq!(repeated.get::<_, i64>(0), first.get::<_, i64>(0));
    assert_eq!(original_events(&owner, seed.cal).await?, saved);

    let deleted = hold_fetch(&listener, &sync, &seed).await?;
    let affected: i64 = owner
        .query_one(
            "SELECT calendar_subscription_delete($1,$2,$3)",
            &[&account.mailbox, &account.user, &seed.sub],
        )
        .await?
        .get(0);
    assert_eq!(affected, 1);
    release_fetch(deleted, "deleted", &series).await?;
    assert!(owner.query(state, &[&seed.sub]).await?.is_empty());
    assert!(original_events(&owner, seed.cal).await?.is_empty());
    common::remove_blob_account(&owner, &account).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_sync_skips_invalid_owner_pairs_and_kick_targets() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    clean(&owner).await?;
    let account = fixture::account(&owner, "sync-local").await?;
    let other = fixture::account(&owner, "sync-foreign").await?;
    let (port, log, server) = fixture_server().await?;
    let url = format!("http://localhost:{port}/empty");
    let seed = seed_sub(
        &owner,
        &account,
        "foreign",
        &url,
        Poll::every_fifteen(None),
        true,
        &[("kept", "Kept")],
    )
    .await?;
    let sync = SubscriptionSync::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?);
    sync.refresh_now(seed.sub, seed.cal + 1, url.clone()).await;
    sync.refresh_now(seed.sub, seed.cal, format!("{url}?changed"))
        .await;
    owner
        .execute(
            "UPDATE calendar_subscriptions SET user_id=$1 WHERE id=$2",
            &[&other.user, &seed.sub],
        )
        .await?;
    let snapshot = "SELECT to_jsonb(s)::text FROM calendar_subscriptions s WHERE id=$1";
    let before: String = owner.query_one(snapshot, &[&seed.sub]).await?.get(0);
    sync.refresh_now(seed.sub, seed.cal, url).await;
    sync.tick().await;
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(
        owner
            .query_one(snapshot, &[&seed.sub])
            .await?
            .get::<_, String>(0),
        before
    );
    assert_eq!(original_events(&owner, seed.cal).await?, seed.existing);
    server.abort();
    clean(&owner).await?;
    common::remove_blob_account(&owner, &account).await?;
    common::remove_blob_account(&owner, &other).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_sync_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let (p, log, server) = fixture_server().await?;
    let world = seed_tick(&owner, p).await?;
    let seeded_at = start(&owner).await?;
    SubscriptionSync::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?)
        .tick()
        .await;
    let result = check_sync(&owner, &world, &log, &seeded_at, Scenario::Tick).await;
    server.abort();
    clean(&owner).await?;
    common::remove_blob_account(&owner, &world.account).await?;
    result
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_empty_calendar_clears_only_with_a_complete_valid_feed() -> Result<(), BoxError>
{
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let (p, log, server) = fixture_server().await?;
    clean(&owner).await?;
    let account = fixture::account(&owner, "gofree-sync").await?;
    let mut subs = Vec::new();
    for (index, path) in [
        "empty",
        "invalid-utf8",
        "truncated",
        "incomplete-event",
        "bad-exdate",
        "bad-role",
        "bare-end",
        "bad-month",
        "bad-day",
        "bad-slot",
        "wrapped-garbage",
        "orphan",
        "partial",
        "bad-move",
    ]
    .into_iter()
    .enumerate()
    {
        let sub = seed_sub(
            &owner,
            &account,
            path,
            &format!("http://localhost:{p}/{path}"),
            Poll::every_fifteen(Some(100 + index as i32)),
            true,
            &[("prior", "Existing")],
        )
        .await?;
        subs.push(sub);
    }
    let world = World { account, subs };
    let seeded_at = start(&owner).await?;
    SubscriptionSync::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?)
        .tick()
        .await;
    let result = check_sync(&owner, &world, &log, &seeded_at, Scenario::Tick).await;
    server.abort();
    clean(&owner).await?;
    common::remove_blob_account(&owner, &world.account).await?;
    result
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_sync_guarded_client_refuses_loopback() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    clean(&owner).await?;
    let account = fixture::account(&owner, "gofree-sync").await?;
    let (p, log, server) = fixture_server().await?;
    let mut subs = Vec::new();
    for (n, url) in [
        format!("http://127.0.0.1:{p}/ok"),
        format!("http://localhost:{p}/ok"),
        format!("http://[::1]:{p}/ok"),
        format!("http://2130706433:{p}/ok"),
        format!("http://0.0.0.0:{p}/ok"),
        format!("http://169.254.169.254:{p}/ok"),
        format!("http://[::ffff:127.0.0.1]:{p}/ok"),
        format!("webcal://127.0.0.1:{p}/ok"),
    ]
    .into_iter()
    .enumerate()
    {
        subs.push(
            seed_sub(
                &owner,
                &account,
                &format!("g{n}"),
                &url,
                Poll::every_fifteen(None),
                false,
                &[],
            )
            .await?,
        );
    }
    let world = World { account, subs };
    let seeded_at = start(&owner).await?;
    SubscriptionSync::new(WorkerPool::from_dsn(db.worker_dsn(), 2)?)
        .tick()
        .await;
    let result = check_sync(&owner, &world, &log, &seeded_at, Scenario::Guarded).await;
    server.abort();
    clean(&owner).await?;
    common::remove_blob_account(&owner, &world.account).await?;
    result
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_sync_kick_fetches_one_subscription_now() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    clean(&owner).await?;
    let account = fixture::account(&owner, "gofree-sync").await?;
    let (p, log, server) = fixture_server().await?;
    // The route stamps last_fetch_at on insert; the kicked row carries stale
    // validators that RefreshSubscriptionNow must ignore, and a second due row must
    // be left alone (it is not part of the kick).
    let kicked = seed_sub(
        &owner,
        &account,
        "kick",
        &format!("http://localhost:{p}/ok"),
        Poll::every_fifteen(Some(0)),
        true,
        &[("stale", "Stale")],
    )
    .await?;
    let other = seed_sub(
        &owner,
        &account,
        "other",
        &format!("http://localhost:{p}/ok2"),
        Poll::every_fifteen(None),
        false,
        &[],
    )
    .await?;
    let (kick_sub, kick_cal, kick_url) = (kicked.sub, kicked.cal, kicked.url.clone());
    let world = World {
        account,
        subs: vec![kicked, other],
    };
    let seeded_at = start(&owner).await?;
    SubscriptionSync::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?)
        .refresh_now(kick_sub, kick_cal, kick_url)
        .await;
    let result = check_sync(&owner, &world, &log, &seeded_at, Scenario::Kick).await;
    server.abort();
    clean(&owner).await?;
    common::remove_blob_account(&owner, &world.account).await?;
    result
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_sync_batch_cap() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("subscription-sync") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    clean(&owner).await?;
    let account = fixture::account(&owner, "gofree-sync").await?;
    let (p, log, server) = fixture_server().await?;
    let mut subs = Vec::new();
    // Twenty-four due feeds, one age each: one tick claims the twenty oldest.
    for n in 1..=24 {
        subs.push(
            seed_sub(
                &owner,
                &account,
                &format!("cap{n}"),
                &format!("http://localhost:{p}/no-validators?cap{n}"),
                Poll::every_fifteen(Some(n * 1440)),
                false,
                &[],
            )
            .await?,
        );
    }
    let world = World { account, subs };
    let seeded_at = start(&owner).await?;
    SubscriptionSync::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?)
        .tick()
        .await;
    let result = check_sync(&owner, &world, &log, &seeded_at, Scenario::Cap).await;
    server.abort();
    clean(&owner).await?;
    common::remove_blob_account(&owner, &world.account).await?;
    result
}
