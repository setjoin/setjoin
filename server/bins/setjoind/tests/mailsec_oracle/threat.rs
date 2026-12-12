//! Slice `threat` (#326): the four threat views and the IP-rule list, create and delete.
//!
//! The threat tables (`auth_attempts`, `auth_lockouts`, `threat_feed_blocks`,
//! `rate_limit_counters`, `ip_rules`) are global, so a case stashes every row, seeds its own and
//! `teardown` removes whatever is left and puts the stash back. `auth_attempts` rows are relative
//! to the run time (a partition for their month is created on demand); the other tables hold
//! fixed 2026-10-0x times. A `view` label is `<view>-<variant>`.
use super::{
    checks::{csv_record, new_id, rows, unique, utc, utc_seconds, Case, Effects, Reply},
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

const TABLES: [&str; 5] = [
    "auth_attempts",
    "auth_lockouts",
    "threat_feed_blocks",
    "rate_limit_counters",
    "ip_rules",
];
const VIEWS: [&str; 4] = ["attempts", "lockouts", "feed-blocks", "rate-counters"];

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "view" => ("GET", "/admin/threat/{view}"),
        "ip-list" => ("GET", "/admin/threat/ip-rules"),
        "ip-create" => ("POST", "/admin/threat/ip-rules"),
        "ip-delete" => ("DELETE", "/admin/threat/ip-rules/{id}"),
        _ => panic!("unknown threat action {action}"),
    }
}

/// The permission that satisfies an action's gate (`requireLogsPerm` / `requireSecurityWrite`).
pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "ip-create" | "ip-delete" => vec!["security.write"],
        _ => vec!["audit.read"],
    }
}

fn split(label: &str) -> (&str, &str) {
    for view in VIEWS {
        if let Some(rest) = label.strip_prefix(view).and_then(|r| r.strip_prefix('-')) {
            return (view, rest);
        }
    }
    ("", label)
}

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut stash = vec![];
    for table in TABLES {
        for row in owner
            .query(&format!("SELECT to_jsonb(t)::text FROM {table} t"), &[])
            .await?
        {
            stash.push(format!("{table}\t{}", row.get::<_, String>(0)));
        }
    }
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; {} COMMIT;",
            TABLES
                .iter()
                .map(|t| format!("DELETE FROM {t};"))
                .collect::<String>()
        ))
        .await?;
    // `auth_attempts` has no default partition: make sure the months the seed spans exist.
    owner
        .batch_execute(
            "DO $$ DECLARE d date; BEGIN \
             FOREACH d IN ARRAY ARRAY[date_trunc('month', now() - interval '13 days')::date, date_trunc('month', now())::date] LOOP \
              IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'auth_attempts_' || to_char(d, 'YYYY_MM')) THEN \
               EXECUTE format('CREATE TABLE %I PARTITION OF auth_attempts FOR VALUES FROM (%L) TO (%L)', 'auth_attempts_' || to_char(d, 'YYYY_MM'), d, (d + interval '1 month')::date); \
              END IF; \
             END LOOP; END $$;",
        )
        .await?;
    let mut vars = std::collections::BTreeMap::new();
    let (_, variant) = split(label);
    if variant != "empty" {
        // Distinct outcomes, addresses and counts keep every sort deterministic.
        let attempts = [
            (
                "203.0.113.7",
                "alice@x.test",
                "imap",
                "failure",
                Some("bad password"),
                Some("US"),
                "now() - interval '12 days' - interval '1 second'",
            ),
            (
                "203.0.113.8",
                "bob@x.test",
                "smtp",
                "success",
                None,
                None,
                "now() - interval '12 days' - interval '2 seconds'",
            ),
            (
                "2001:db8::1",
                "carol<&>@x.test",
                "http",
                "lockout",
                Some("too many <tries>"),
                Some("DE"),
                "now() - interval '12 days' - interval '3 seconds'",
            ),
            (
                "198.51.100.9",
                "=cmd|' /C calc'!A0",
                "http",
                "threat_blocked",
                Some("=formula"),
                Some("CN"),
                "now() - interval '12 days' - interval '4 seconds'",
            ),
            (
                "192.0.2.44",
                "\u{e9}milie@x.test",
                "http",
                "rate_limited",
                Some(""),
                Some("FR"),
                "now() - interval '2 hours'",
            ),
            (
                "192.0.2.45",
                "dave@x.test",
                "pop3",
                "geo_blocked",
                Some("blocked, \"quoted\""),
                Some("RU"),
                "now() - interval '10 days'",
            ),
        ];
        for (ip, user, protocol, outcome, reason, geo, at) in attempts {
            owner
                .execute(
                    &format!("INSERT INTO auth_attempts (source_ip,target_username,protocol,outcome,failure_reason,geo_country,occurred_at) VALUES ($1::text::inet,$2,$3,$4,$5,$6,{at})"),
                    &[&ip, &user, &protocol, &outcome, &reason, &geo],
                )
                .await?;
        }
        let lockouts: [(&str, i32, &str, i32, &str); 5] = [
            (
                "ip:203.0.113.7",
                5,
                "2026-10-05T10:00:00Z",
                2,
                "2026-10-01T10:00:05Z",
            ),
            (
                "user:alice@x.test",
                3,
                "2026-10-04T10:00:00Z",
                1,
                "2026-10-01T10:00:04Z",
            ),
            (
                "user:=SUM(A1)",
                8,
                "2026-10-06T10:00:00.25Z",
                3,
                "2026-10-01T10:00:03.5Z",
            ),
            (
                "ip:2001:db8::7",
                1,
                "2026-10-03T10:00:00Z",
                0,
                "2026-10-01T10:00:02Z",
            ),
            (
                "user:bob<&>",
                2,
                "2026-10-02T10:00:00Z",
                0,
                "2026-10-01T10:00:01Z",
            ),
        ];
        for (key, failed, until, level, updated) in lockouts {
            owner
                .execute(
                    "INSERT INTO auth_lockouts (lockout_key,failed_count,locked_until,escalation_level,updated_at) VALUES ($1,$2,$3::text::timestamptz,$4,$5::text::timestamptz)",
                    &[&key, &failed, &until, &level, &updated],
                )
                .await?;
        }
        let feeds: [(&str, &str, &str); 4] = [
            ("192.0.2.0/24", "spamhaus-drop", "2026-10-01T10:00:04Z"),
            ("198.51.100.0/24", "dshield", "2026-10-01T10:00:03Z"),
            ("203.0.113.0/25", "=feed(evil)", "2026-10-01T10:00:02.125Z"),
            (
                "2001:db8:1::/48",
                "tor \u{fc}nicode",
                "2026-10-01T10:00:01Z",
            ),
        ];
        for (cidr, source, added) in feeds {
            owner
                .execute(
                    "INSERT INTO threat_feed_blocks (cidr,source,added_at) VALUES ($1::text::inet,$2,$3::text::timestamptz)",
                    &[&cidr, &source, &added],
                )
                .await?;
        }
        let rates: [(&str, i32, &str, Option<&str>); 5] = [
            (
                "ip:203.0.113.7",
                40,
                "2026-10-01T10:00:05Z",
                Some("2026-10-01T10:05:05Z"),
            ),
            ("login:alice", 5, "2026-10-01T10:00:04Z", None),
            (
                "api:key-1",
                120,
                "2026-10-01T10:00:03.5Z",
                Some("2026-10-01T11:00:03Z"),
            ),
            (
                "ip:198.51.100.9",
                7,
                "2026-10-01T10:00:02Z",
                Some("2026-10-01T10:30:02Z"),
            ),
            (
                "@weird,key",
                1,
                "2026-10-01T10:00:01Z",
                Some("2026-10-01T10:10:01Z"),
            ),
        ];
        for (key, count, start, blocked) in rates {
            owner
                .execute(
                    "INSERT INTO rate_limit_counters (key,count,window_start,blocked_until) VALUES ($1,$2,$3::text::timestamptz,$4::text::timestamptz)",
                    &[&key, &count, &start, &blocked],
                )
                .await?;
        }
        let rules = [
            (
                "10.0.0.0/8",
                "block",
                "internal <net> & co",
                None,
                "2026-10-01T10:00:04Z",
                Some(a.user),
            ),
            (
                "198.51.100.0/24",
                "allow",
                "partner",
                Some("2026-12-31T00:00:00Z"),
                "2026-10-01T10:00:03Z",
                Some(b.user),
            ),
            (
                "2001:db8::/32",
                "block",
                "v6 range",
                None,
                "2026-10-01T10:00:02Z",
                None,
            ),
            (
                "203.0.113.9/32",
                "block",
                "\u{e9} unicode",
                Some("2026-10-02T00:00:00Z"),
                "2026-10-01T10:00:01Z",
                Some(a.user),
            ),
        ];
        for (n, (cidr, act, description, expires, created, by)) in rules.into_iter().enumerate() {
            let id: i64 = owner
                .query_one(
                    "INSERT INTO ip_rules (cidr,action,description,expires_at,created_at,created_by) VALUES ($1::text::inet,$2,$3,$4::text::timestamptz,$5::text::timestamptz,$6) RETURNING id",
                    &[&cidr, &act, &description, &expires, &created, &by],
                )
                .await?
                .get(0);
            let key: &'static str = ["r1", "r2", "r3", "r4"][n];
            vars.insert(key, id);
        }
    }
    // Infinite dates are legal PostgreSQL values with no timestamp text.
    // Place one after valid rows to exercise complete-result guarantees.
    match label {
        "lockouts-incomplete" => owner
            .execute(
                "UPDATE auth_lockouts SET locked_until='-infinity' WHERE lockout_key='user:bob<&>'",
                &[],
            )
            .await?,
        "feed-blocks-incomplete" => owner
            .execute(
                "UPDATE threat_feed_blocks SET added_at='-infinity' WHERE cidr='2001:db8:1::/48'",
                &[],
            )
            .await?,
        "rate-counters-incomplete" => {
            owner
                .execute(
                    "UPDATE rate_limit_counters SET window_start='-infinity' WHERE count=1",
                    &[],
                )
                .await?
        }
        _ => 0,
    };
    let _ = action;
    Ok(Seed {
        stash,
        directory: None,
        vars,
    })
}

/// Removes whatever the case left in the threat tables and restores the stash.
pub async fn teardown(owner: &tokio_postgres::Client, seed: &Seed) -> Result<(), BoxError> {
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; {} COMMIT;",
            TABLES
                .iter()
                .map(|t| format!("DELETE FROM {t};"))
                .collect::<String>()
        ))
        .await?;
    for entry in &seed.stash {
        let (table, row) = entry.split_once('\t').ok_or("stash entry")?;
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica;")
            .await?;
        owner
            .execute(
                &format!("INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, $1::text::jsonb)"),
                &[&row],
            )
            .await?;
        owner.batch_execute("COMMIT;").await?;
    }
    Ok(())
}

/// The query of a `view` case, per view where the column names differ.
fn view_query(view: &str, variant: &str) -> String {
    let sort = |attempts: &str, lockouts: &str, feed: &str, rate: &str| {
        match view {
            "attempts" => attempts,
            "lockouts" => lockouts,
            "feed-blocks" => feed,
            _ => rate,
        }
        .to_owned()
    };
    match variant {
        "limit" => "?limit=2".into(),
        "offset" => "?limit=2&offset=2".into(),
        "big-limit" => "?limit=9999".into(),
        "bad-limit" => "?limit=abc&offset=zz".into(),
        "zero-limit" => "?limit=0".into(),
        "negative-offset" => "?offset=-5".into(),
        "huge-offset" => "?offset=3000000000".into(),
        "sort" => sort(
            "?sort=source_ip&dir=asc",
            "?sort=failed_count&dir=asc",
            "?sort=source",
            "?sort=window_start&dir=asc",
        ),
        "sort-desc" => sort(
            "?sort=OUTCOME&dir=desc",
            "?sort=updated_at&dir=DESC",
            "?sort=source&dir=desc",
            "?sort=blocked_until&dir=desc",
        ),
        "sort-bad" => "?sort=id&dir=desc".into(),
        "sort-injection" => "?sort=occurred_at%3B+DROP+TABLE+auth_attempts&dir=asc".into(),
        "query" => sort("?q=alice", "?q=alice", "?q=drop", "?q=ip:203"),
        "query-address" => "?q=203.0.113".into(),
        "query-wildcard" => "?q=%25".into(),
        "query-none" => "?q=zzz-no-match".into(),
        "since" => "?since=24h".into(),
        "since-days" => "?since=7+days".into(),
        "since-wide" => "?since=30+days".into(),
        "since-ignored" => "?since=bogus".into(),
        "bad-since" => "?since=bogus".into(),
        "bad-utf8" => "?q=%ff".into(),
        "csv" => "?format=csv".into(),
        "csv-limit" => "?format=csv&limit=2&offset=1".into(),
        "csv-sorted" => "?format=csv&q=a".into(),
        "csv-upper" => "?format=CSV".into(),
        "ignored-query" => "?x=%zz&format=json&unknown=1".into(),
        _ => String::new(),
    }
}

fn create_body(variant: &str) -> String {
    let rule = |cidr: &str, action: &str, description: &str| {
        json!({"cidr": cidr, "action": action, "description": description}).to_string()
    };
    match variant {
        "success-expires" => json!({"cidr":"192.0.2.0/24","action":"block","description":"scanner","expiresAt":"2100-01-01T00:00:00Z"}).to_string(),
        "success-null-expires" => r#"{"cidr":"2001:db8:ffff::/48","action":"allow","description":"v6 <ok> & fine","expiresAt":null}"#.into(),
        "success-nonmasked" => rule("198.51.100.77/24", "block", "host bits set"),
        "success-extra-fields" => r#"{"cidr":"192.0.2.0/25","action":"block","description":"extra","createdBy":999999,"id":5,"unknown":[1]}"#.into(),
        "success-case-keys" => r#"{"CIDR":"192.0.2.128/25","Action":"allow","DESCRIPTION":"folded","ExpiresAt":"2100-02-03T04:05:06+02:00"}"#.into(),
        "success-trailing" => r#"{"cidr":"192.0.2.0/26","action":"block","description":"trailing"} trailing text"#.into(),
        "success-v4mapped" => rule("::ffff:192.0.2.1/128", "block", "mapped"),
        "duplicate-field"=>r#"{"cidr":"192.0.2.0/25","action":"block","action":"allow","description":"duplicate"}"#.into(),
        "invalid-json" => "{".into(),
        "empty-body" => String::new(),
        "array-body" => "[]".into(),
        "null-body" => "null".into(),
        "wrong-type" => r#"{"cidr":5,"action":"block","description":"x"}"#.into(),
        "wrong-type-expires" => r#"{"cidr":"192.0.2.0/24","action":"block","description":"x","expiresAt":5}"#.into(),
        "bad-cidr-nomask" => rule("192.0.2.1", "block", "x"),
        "bad-cidr-text" => rule("not-an-ip/8", "block", "x"),
        "bad-cidr-octet" => rule("256.0.0.1/8", "block", "x"),
        "bad-cidr-bits" => rule("10.0.0.0/33", "block", "x"),
        "bad-cidr-bits-text" => rule("10.0.0.0/x", "block", "x"),
        "bad-cidr-bits-zero-pad" => rule("10.0.0.0/08", "block", "x"),
        "bad-cidr-zone" => rule("fe80::1%eth0/64", "block", "x"),
        "bad-cidr-short" => rule("10.0/8", "block", "x"),
        "bad-cidr-leading-zero" => rule("010.0.0.0/8", "block", "x"),
        "bad-cidr-unicode" => rule("10.0.0.\u{e9}/8", "block", "x"),
        "bad-cidr-control" => rule("10.0.0.0\u{1}/8", "block", "x"),
        "bad-cidr-v6" => rule("1::2::3/64", "block", "x"),
        "bad-cidr-v6-bits" => rule("::1/129", "block", "x"),
        "bad-cidr-embedded" => rule("::1.2.3/96", "block", "x"),
        "bad-cidr-empty" => rule("", "block", "x"),
        "bad-action" => rule("192.0.2.0/24", "permit", "x"),
        "bad-action-case" => rule("192.0.2.0/24", "Block", "x"),
        "bad-action-quote" => rule("192.0.2.0/24", "a\"b<c>", "x"),
        "no-description" => rule("192.0.2.0/24", "block", ""),
        "bad-expires" => json!({"cidr":"192.0.2.0/24","action":"block","description":"x","expiresAt":"not a time"}).to_string(),
        "empty-expires" => json!({"cidr":"192.0.2.0/24","action":"block","description":"x","expiresAt":""}).to_string(),
        _ => rule("192.0.2.0/24", "block", "scanner <bad> & co"),
    }
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let (view, variant) = split(label);
    let var = |k: &str| seed.vars.get(k).copied().unwrap_or(0);
    let mut req = Req {
        path: pattern.to_owned(),
        query: String::new(),
        body: String::new(),
        headers: vec![],
    };
    match action {
        "view" => {
            req.path = match label {
                "unknown" => "/admin/threat/bogus".to_owned(),
                "unknown-escaped" => "/admin/threat/%3Cb%3E%26x".to_owned(),
                // The persona cases (`denied`, `scoped`) read the attempts view.
                _ if view.is_empty() => "/admin/threat/attempts".to_owned(),
                _ => format!("/admin/threat/{view}"),
            };
            req.query = view_query(view, variant);
        }
        "ip-list" => {
            req.query = match variant {
                "limit" => "?limit=2".into(),
                "offset" => "?limit=2&offset=1".into(),
                "big-limit" => "?limit=9999".into(),
                "bad-limit" => "?limit=abc&offset=zz".into(),
                "zero-limit" => "?limit=0".into(),
                "negative-offset" => "?offset=-5".into(),
                "ignored-query" => "?x=%zz&sort=id".into(),
                _ => String::new(),
            };
        }
        "ip-create" => {
            req.body = create_body(variant);
        }
        "ip-delete" => {
            let id = match variant {
                "bad-id" => "abc".to_owned(),
                "zero-id" => "0".to_owned(),
                "negative-id" => "-4".to_owned(),
                "huge-id" => "99999999999999999999".to_owned(),
                "missing" | "empty" => "999999999".to_owned(),
                "plus-id" => format!("%2B{}", var("r2")),
                "success-v6" => var("r3").to_string(),
                _ => var("r1").to_string(),
            };
            req.path = pattern.replace("{id}", &id);
        }
        _ => panic!("unknown threat action {action}"),
    }
    req
}

pub async fn snapshot(
    owner: &tokio_postgres::Client,
    _a: &Account,
    _b: &Account,
    _seed: &Seed,
) -> Result<Value, BoxError> {
    Ok(json!({
        "ip_rules":super::rows(owner,"SELECT (to_jsonb(r)||jsonb_build_object('cidr',r.cidr::text))::text FROM ip_rules r ORDER BY id").await?,
        "attempts":super::rows(owner,"SELECT to_jsonb(a)::text FROM auth_attempts a ORDER BY id").await?,
        "lockouts":super::rows(owner,"SELECT to_jsonb(l)::text FROM auth_lockouts l ORDER BY updated_at DESC").await?,
        // Ask the fixture database for local collation (the punctuation in
        // a source name can move between en_US and C locales).
        "source_order":super::rows(owner,"SELECT to_jsonb(f.source)::text FROM threat_feed_blocks f ORDER BY source").await?,
        "feed-blocks":super::rows(owner,"SELECT to_jsonb(f)::text FROM threat_feed_blocks f ORDER BY cidr").await?,
        "rate-counters":super::rows(owner,"SELECT to_jsonb(r)::text FROM rate_limit_counters r ORDER BY window_start DESC").await?,
    }))
}

fn typed(status: u16, path: &str, kind: &str, detail: &str) -> Reply {
    let mut problem = setjoin_conformance::check::problem(status, path, detail);
    problem["type"] = json!(format!("https://setjoin.com/errors/{kind}"));
    Reply::json(status, problem).header("content-language", "en")
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let path = &case.req.path;
    let (view, variant) = split(case.label);
    if case.label == "denied"
        || (case.label == "scoped" && matches!(case.action, "view" | "ip-list"))
    {
        return Ok(case.denied(
            effects,
            if matches!(case.action, "ip-create" | "ip-delete") {
                "security.write"
            } else {
                "audit.read"
            },
        ));
    }
    if matches!(variant, "ignored-query" | "bad-utf8") {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    if matches!(
        variant,
        "incomplete" | "bad-since" | "huge-offset" | "bad-expires" | "empty-expires"
    ) {
        return Ok(typed(
            500,
            path,
            "internal-error",
            "An unexpected error occurred. Please try again.",
        ));
    }
    match case.action {
        "view" if matches!(variant, "unknown" | "unknown-escaped") => {
            let name = if variant == "unknown" {
                "bogus"
            } else {
                "<b>&x"
            };
            Ok(typed(404,&format!("/admin/threat/{name}"),"not-found",
                &format!("Unknown threat view: {name}. Valid views: attempts, lockouts, feed-blocks, rate-counters.")))
        }
        "view" => report(case, view, variant),
        "ip-list" => rules(case),
        "ip-create" => create(case, effects),
        "ip-delete" => delete(case, effects),
        _ => Err(format!("unknown report {view}/{variant}").into()),
    }
}

fn page(variant: &str, rule: bool) -> (usize, usize) {
    match variant {
        "limit" => (2, 0),
        "offset" if rule => (2, 1),
        "offset" => (2, 2),
        "csv-limit" => (2, 1),
        "big-limit" => (500, 0),
        _ => (100, 0),
    }
}

// The fixture assigns each column distinct values. Refer to its pre-request
// row positions so the expected matches and ordering are independent of the
// service's sorting and filtering code.
fn selected<'a>(before: &'a Value, view: &str, variant: &str) -> Result<Vec<&'a Value>, BoxError> {
    let data = rows(&before[view])?;
    let indexes: &[usize] = match (view, variant) {
        (_, "empty" | "query-none") => &[],
        ("attempts", "sort") => &[4, 5, 3, 0, 1, 2],
        ("attempts", "sort-desc") => &[3, 1, 4, 2, 5, 0],
        ("attempts", "query") => &[0],
        ("attempts", "query-address") => &[0, 1],
        ("attempts", "since" | "since-days") => &[4],
        ("attempts", "csv-sorted") => &[5, 0, 2, 3],
        ("attempts", _) => &[4, 5, 0, 1, 2, 3],
        ("lockouts", "sort") => &[3, 4, 1, 0, 2],
        ("lockouts", "sort-desc") => &[0, 1, 2, 3, 4],
        ("lockouts", "query") => &[1],
        ("lockouts", _) => &[2, 0, 1, 3, 4],
        ("feed-blocks", "sort" | "sort-desc") => {
            let mut ordered = rows(&before["source_order"])?
                .iter()
                .map(|source| unique(&before[view], "source", source))
                .collect::<Result<Vec<_>, _>>()?;
            if variant == "sort-desc" {
                ordered.reverse();
            }
            return Ok(ordered);
        }
        ("feed-blocks", "query") => &[0],
        ("feed-blocks", "query-address") => &[2],
        ("feed-blocks", _) => &[0, 1, 2, 3],
        ("rate-counters", "sort") => &[4, 3, 2, 1, 0],
        ("rate-counters", "sort-desc") => &[1, 2, 3, 4, 0],
        ("rate-counters", "query") => &[0],
        ("rate-counters", _) => &[2, 0, 3, 1, 4],
        _ => return Err(format!("unknown view {view}").into()),
    };
    indexes
        .iter()
        .map(|&i| {
            data.get(i)
                .ok_or_else(|| format!("missing {view} fixture row {i}").into())
        })
        .collect()
}

fn report(case: &Case<'_>, view: &str, variant: &str) -> Result<Reply, BoxError> {
    let fields: &[(&str, &str)] = match view {
        "attempts" => &[
            ("source_ip", "sourceIp"),
            ("target_username", "targetUsername"),
            ("protocol", "protocol"),
            ("outcome", "outcome"),
            ("failure_reason", "failureReason"),
            ("geo_country", "geoCountry"),
            ("occurred_at", "occurredAt"),
        ],
        "lockouts" => &[
            ("lockout_key", "lockoutKey"),
            ("failed_count", "failedCount"),
            ("locked_until", "lockedUntil"),
            ("escalation_level", "escalationLevel"),
            ("updated_at", "updatedAt"),
        ],
        "feed-blocks" => &[
            ("cidr", "cidr"),
            ("source", "source"),
            ("added_at", "addedAt"),
        ],
        "rate-counters" => &[
            ("key", "key"),
            ("count", "count"),
            ("window_start", "windowStart"),
            ("blocked_until", "blockedUntil"),
        ],
        _ => return Err("unknown report".into()),
    };
    let selected = selected(case.before, view, variant)?;
    let total = selected.len();
    let (limit, offset) = page(variant, false);
    let export = matches!(variant, "csv" | "csv-limit" | "csv-sorted");
    let mut document = csv_record(fields.iter().map(|(name, _)| name));
    let mut items = Vec::new();
    for row in selected.iter().skip(offset).take(limit) {
        let mut item = json!({});
        let mut cells = Vec::new();
        for &(field, name) in fields {
            let value = &row[field];
            let (json, cell) = match field {
                "blocked_until" if value.is_null() => (Value::Null, "<nil>".to_owned()),
                "occurred_at" | "locked_until" | "updated_at" | "added_at" | "window_start"
                | "blocked_until" => {
                    let time = utc(value)?;
                    (
                        json!(time),
                        time.replace('T', " ").replace('Z', " +0000 UTC"),
                    )
                }
                "failure_reason" | "geo_country" if value.is_null() => (json!(""), String::new()),
                _ if value.is_number() => (value.clone(), value.to_string()),
                _ => (
                    value.clone(),
                    value.as_str().ok_or("missing report text")?.to_owned(),
                ),
            };
            item[name] = json;
            cells.push(cell);
        }
        document.push_str(&csv_record(cells));
        items.push(item);
    }
    if export {
        let day = case
            .start
            .to_zoned(jiff::tz::TimeZone::system())
            .strftime("%Y%m%d")
            .to_string();
        return Ok(Reply::csv(document, &format!("threat-{view}-{day}.csv")));
    }
    Ok(Reply::json(
        200,
        json!({"limit":limit,"offset":offset,"rows":items,"total":total}),
    ))
}

fn rules(case: &Case<'_>) -> Result<Reply, BoxError> {
    let rules = rows(&case.before["ip_rules"])?;
    let (limit, offset) = page(case.label, true);
    let mut result = vec![];
    for row in rules.iter().skip(offset).take(limit) {
        let expires = (!row["expires_at"].is_null())
            .then(|| utc_seconds(&row["expires_at"]))
            .transpose()?;
        result.push(json!({
            "id":row["id"],"action":row["action"],"cidr":row["cidr"],"description":row["description"],
            "createdAt":utc_seconds(&row["created_at"])?,"createdBy":row["created_by"],"expiresAt":expires
        }));
    }
    Ok(Reply::json(
        200,
        json!({"limit":limit,"offset":offset,"rows":result,"total":rules.len()}),
    ))
}

fn cidr_error(label: &str, input: &str) -> Result<String, BoxError> {
    let (address, bits) = input.split_once('/').unwrap_or((input, ""));
    let quote = |s: &str| json!(s).to_string().replace("\\u0001", "\\x01");
    let invalid = |reason: &str| format!("ParseAddr({}): {reason}", quote(address));
    let reason = match label {
        "bad-cidr-empty" | "bad-cidr-nomask" => "no '/'".to_owned(),
        "bad-cidr-zone" => "IPv6 zones cannot be present in a prefix".to_owned(),
        "bad-cidr-bits" | "bad-cidr-v6-bits" => "prefix length out of range".to_owned(),
        "bad-cidr-bits-text" | "bad-cidr-bits-zero-pad" => {
            format!("bad bits after slash: {}", quote(bits))
        }
        "bad-cidr-text" => invalid("unable to parse IP"),
        "bad-cidr-octet" => invalid("IPv4 field has value >255"),
        "bad-cidr-leading-zero" => invalid("IPv4 field has octet with leading zero"),
        "bad-cidr-short" | "bad-cidr-embedded" => invalid("IPv4 address too short"),
        "bad-cidr-v6" => invalid(r#"multiple :: in address (at ":3")"#),
        "bad-cidr-unicode" | "bad-cidr-control" => {
            let last = address
                .chars()
                .next_back()
                .ok_or("missing final character")?;
            invalid(&format!(
                "unexpected character (at {})",
                quote(&last.to_string())
            ))
        }
        _ => return Err("unrecognized CIDR case".into()),
    };
    let value = quote(input);
    Ok(format!(
        "invalid CIDR {value}: netip.ParsePrefix({value}): {reason}"
    ))
}

fn rule_audit(case: &Case<'_>, action: &str, id: i64, before: Value) -> Value {
    json!({"user_id":case.a.user,"ip":"127.0.0.1","action":action,"target_type":"ip_rule","target_id":id,
           "before_state":before,"after_state":null,"notes":""})
}

fn create(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let bad = |message: &str| Reply::at(400, &case.req.path, message);
    if matches!(
        case.label,
        "success-extra-fields"
            | "success-case-keys"
            | "success-trailing"
            | "invalid-json"
            | "empty-body"
            | "array-body"
            | "null-body"
            | "wrong-type"
            | "wrong-type-expires"
            | "duplicate-field"
    ) {
        return Ok(bad(
            "request body must be JSON with cidr, action, and description fields",
        ));
    }
    let input: Value = serde_json::from_str(&case.req.body)?;
    if case.label.starts_with("bad-cidr-") {
        return Ok(bad(&cidr_error(
            case.label,
            input["cidr"].as_str().ok_or("missing cidr")?,
        )?));
    }
    if case.label.starts_with("bad-action") {
        return Ok(bad(&format!(
            "action must be 'allow' or 'block', got {}",
            input["action"]
        )));
    }
    if case.label == "no-description" {
        return Ok(bad("description is required"));
    }

    let records = rows(&case.after["ip_rules"])?;
    let prior = &case.before["ip_rules"];
    let inserted = records.last().ok_or("missing inserted IP rule")?;
    let id = new_id(inserted, prior)?;
    let expires = (case.label == "success-expires").then_some("2100-01-01T00:00:00+00:00");
    effects.rows["ip_rules"].as_array_mut().ok_or("missing IP rules")?.push(json!({
        "id":id,"cidr":input["cidr"], "action":input["action"],"description":input["description"],
        "created_by":case.a.user,"created_at":case.generated(&inserted["created_at"])?,"expires_at":expires
    }));
    effects.audit = Some(rule_audit(
        case,
        "ip_rule_create",
        id,
        json!({
            "cidr":input["cidr"], "action_value":input["action"],"description":input["description"]
        }),
    ));
    effects.receipt = Some("threat.ip_rule.create");
    Ok(Reply::json(201, json!({"id":id})))
}

fn delete(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let id = match case.label {
        "bad-id" | "zero-id" | "negative-id" | "huge-id" => {
            return Ok(Reply::at(
                400,
                &case.req.path,
                "id must be a positive integer",
            ))
        }
        "missing" | "empty" => 999999999,
        "plus-id" => case.seed.vars["r2"],
        "success-v6" => case.seed.vars["r3"],
        _ => case.seed.vars["r1"],
    };
    if case.repeat || matches!(case.label, "missing" | "empty") {
        return Ok(typed(
            404,
            &case.req.path,
            "not-found",
            &format!("ip_rule {id} not found"),
        ));
    }
    // The audited reducer rolls a no-op back before receipt creation.
    effects.receipt = Some("threat.ip_rule.delete");
    let target = unique(&case.before["ip_rules"], "id", &json!(id))?;
    effects.audit = Some(rule_audit(
        case,
        "ip_rule_delete",
        id,
        json!({"cidr":target["cidr"],"action_value":target["action"]}),
    ));
    effects.rows["ip_rules"]
        .as_array_mut()
        .ok_or("missing IP rules")?
        .retain(|r| r["id"] != id);
    Ok(Reply::empty(204))
}
