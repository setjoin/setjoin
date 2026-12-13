//! Slice `dlp` (#325): DLP patterns, anti-phishing configuration and the link-protect audit
//! list. `dlp_policies`, the `antiphish%` configuration rows and `link_protect_audit` are
//! global, so a case moves every row it did not seed aside (triggers off) and `teardown`
//! removes its own rows and puts the others back.
use super::{
    checks::{new_id, rows, unique, Case, Effects, Reply, MAIL_READ},
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "patterns-get" => ("GET", "/admin/dlp/patterns"),
        "patterns-put" => ("PUT", "/admin/dlp/patterns"),
        "anti-get" => ("GET", "/admin/anti-phish"),
        "anti-put" => ("PUT", "/admin/anti-phish"),
        "audit" => ("GET", "/admin/link-protect/audit"),
        _ => panic!("unknown dlp action {action}"),
    }
}

/// The permission that satisfies an action's gate.
pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "patterns-put" => vec!["mail.security"],
        "anti-put" => vec!["security.write"],
        "audit" => vec!["audit.read"],
        _ => vec!["mail.pipeline"],
    }
}

const TABLES: [(&str, &str); 4] = [
    ("dlp_violations", "TRUE"),
    ("dlp_policies", "TRUE"),
    ("system_config", "key LIKE 'antiphish%'"),
    ("link_protect_audit", "TRUE"),
];

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    // Move every foreign row aside so reads show exactly this case's rows.
    let mut stash = vec![];
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica;")
        .await?;
    for (table, filter) in TABLES {
        for row in owner
            .query(
                &format!("SELECT to_jsonb(t)::text FROM {table} t WHERE {filter}"),
                &[],
            )
            .await?
        {
            stash.push(format!("{table}|{}", row.get::<_, String>(0)));
        }
        owner
            .batch_execute(&format!("DELETE FROM {table} WHERE {filter}"))
            .await?;
    }
    owner.batch_execute("COMMIT;").await?;
    let mut vars = std::collections::BTreeMap::new();
    match action {
        "patterns-get" | "patterns-put" if label != "empty" => {
            // (name, regex, action, enabled, domain, is_pattern, priority)
            let rows = [
                (
                    "p2 <card> & co",
                    "\\b\\d{16}\\b",
                    "quarantine",
                    true,
                    None,
                    true,
                    1,
                ),
                (
                    "p1 ssn",
                    "\\b\\d{3}-\\d{2}-\\d{4}\\b",
                    "block",
                    true,
                    None,
                    true,
                    0,
                ),
                ("p4 low", "secret", "warn", false, None, true, 3),
                (
                    "p3 mail",
                    "[a-z]+@[a-z]+",
                    "notify_admin",
                    true,
                    None,
                    true,
                    2,
                ),
                ("a-own", "alpha", "block", true, Some(a.domain), true, 4),
                (
                    "b-own",
                    "bravo",
                    "quarantine",
                    true,
                    Some(b.domain),
                    true,
                    5,
                ),
                ("policy-not-pattern", "x", "block", true, None, false, 6),
                ("p5 same-priority", "tie", "block", true, None, true, 1),
            ];
            for (i, (name, regex, act, enabled, domain, pattern, priority)) in
                rows.iter().enumerate()
            {
                let id: i64 = owner
                    .query_one(
                        "INSERT INTO dlp_policies (name,regex_patterns,action,enabled,domain_id,is_pattern,priority,applies_to_all) \
                         VALUES ($1,ARRAY[$2],$3,$4,$5,$6,$7,true) RETURNING id",
                        &[name, regex, act, enabled, domain, pattern, priority],
                    )
                    .await?
                    .get(0);
                vars.insert(["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"][i], id);
            }
            if label == "violation-blocks" {
                owner
                    .execute(
                        "INSERT INTO dlp_violations (policy_id,mailbox_id,violation_type,action_taken) VALUES ($1,$2,'regex','blocked')",
                        &[&vars["d0"], &a.mailbox],
                    )
                    .await?;
            }
        }
        "anti-get" if label != "defaults" => {
            let rows: &[(&str, &str)] = match label {
                "mixed" => &[
                    ("antiphish_display_name", "\"true\""),
                    ("antiphish_lookalike", "\"True\""),
                    ("antiphish_contact_graph", "1"),
                    ("antiphish_strict_mode", "true"),
                    ("antiphish_exclusion_domains", "null"),
                    ("antiphish_exclusion_users", "{\"a\":1}"),
                ],
                "bad-list" => &[
                    ("antiphish_display_name", "false"),
                    ("antiphish_exclusion_domains", "[1,2]"),
                    ("antiphish_exclusion_users", "[\"u@x.test\",null,\"<b>\"]"),
                ],
                "string-lists" => &[
                    ("antiphish_exclusion_domains", "\"[\\\"x.test\\\"]\""),
                    ("antiphish_exclusion_users", "\"\""),
                ],
                _ => &[
                    ("antiphish_display_name", "false"),
                    ("antiphish_lookalike", "false"),
                    ("antiphish_contact_graph", "true"),
                    ("antiphish_strict_mode", "true"),
                    ("antiphish_exclusion_domains", "[\"a.test\",\"b & c.test\"]"),
                    ("antiphish_exclusion_users", "[\"ceo@a.test\"]"),
                ],
            };
            for (k, v) in rows {
                owner
                    .execute(
                        "INSERT INTO system_config (key,value) VALUES ($1,$2::text::jsonb)",
                        &[k, v],
                    )
                    .await?;
            }
        }
        "anti-put" if label == "overwrite" || label == "repeat" => {
            for (k, v) in [
                ("antiphish_display_name", "false"),
                ("antiphish_exclusion_users", "[\"old@x.test\"]"),
            ] {
                owner
                    .execute("INSERT INTO system_config (key,value,description) VALUES ($1,$2::text::jsonb,'seeded')", &[&k, &v])
                    .await?;
            }
        }
        "audit" if label != "empty" => {
            // (hash, verdict, scanner, message, mailbox, ip, created)
            let mut rows = [
                (
                    "hash-a",
                    "safe",
                    "spamhaus",
                    Some(11_i64),
                    a.mailbox,
                    Some("10.0.0.1"),
                    "2026-10-05T10:00:00Z",
                ),
                (
                    "hash-b",
                    "malicious",
                    "safebrowsing",
                    Some(12),
                    b.mailbox,
                    Some("10.0.0.2"),
                    "2026-10-04T10:00:00Z",
                ),
                (
                    "hash-a",
                    "unknown",
                    "pipeline",
                    Some(13),
                    a.mailbox,
                    Some("::1"),
                    "2026-10-03T10:00:00.123456Z",
                ),
                (
                    "hash-c",
                    "safe",
                    "spamhaus",
                    Some(14),
                    a.mailbox,
                    Some(""),
                    "2026-10-02T10:00:00Z",
                ),
                (
                    "hash-d",
                    "safe",
                    "spamhaus",
                    Some(15),
                    a.mailbox,
                    Some("10.0.0.5"),
                    "2026-10-01T10:00:00Z",
                ),
            ];
            if label == "null-message" {
                rows[1].3 = None;
            }
            if label == "null-ip" {
                rows[2].5 = None;
            }
            for (i, (hash, verdict, scanner, message, mailbox, ip, at)) in rows.iter().enumerate() {
                let id: i64 = owner
                    .query_one(
                        "INSERT INTO link_protect_audit (url_hash,verdict,scanner,message_id,mailbox_id,client_ip,created_at) \
                         VALUES ($1,$2,$3,$4,$5,$6,$7::text::timestamptz) RETURNING id",
                        &[hash, verdict, scanner, message, mailbox, ip, at],
                    )
                    .await?
                    .get(0);
                vars.insert(["l0", "l1", "l2", "l3", "l4"][i], id);
            }
        }
        _ => {}
    }
    Ok(Seed {
        stash,
        directory: None,
        vars,
    })
}

/// Removes this case's rows, then restores the rows moved aside.
pub async fn teardown(owner: &tokio_postgres::Client, seed: &Seed) -> Result<(), BoxError> {
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica;")
        .await?;
    for (table, filter) in TABLES {
        owner
            .batch_execute(&format!("DELETE FROM {table} WHERE {filter}"))
            .await?;
    }
    for row in &seed.stash {
        let (table, json) = row.split_once('|').ok_or("stash row")?;
        owner
            .execute(
                &format!("INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, $1::text::jsonb)"),
                &[&json],
            )
            .await?;
    }
    owner.batch_execute("COMMIT;").await?;
    Ok(())
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let _ = seed;
    let body = match (action, label) {
        ("patterns-put", "empty-body") | ("anti-put", "empty-body") => String::new(),
        ("patterns-put", "invalid-json") | ("anti-put", "invalid-json") => "{".into(),
        ("patterns-put", "wrong-type") => "{\"name\":\"x\"}".into(),
        ("patterns-put", "bad-field") => "[{\"name\":5}]".into(),
        ("patterns-put", "bad-id") => "[{\"id\":\"x\",\"name\":\"n\"}]".into(),
        ("patterns-put", "empty-array") => "[]".into(),
        ("patterns-put", "null") => "null".into(),
        ("patterns-put", "null-element") => "[null,{\"name\":\"after\"}]".into(),
        ("patterns-put", "folded-keys") => "[{\"ID\":7,\"NAME\":\"Up\",\"Regex\":\"r\",\"SEVERITY\":\"high\",\"Enabled\":true,\"extra\":[1]}]".into(),
        ("patterns-put", "all-severities") => json!([
            {"name":"one","regex":" a ","severity":"low","enabled":true},
            {"name":"two","regex":"b","severity":"medium","enabled":false},
            {"name":"three","regex":"c","severity":"high","enabled":true},
            {"name":"four","regex":"d","severity":"critical","enabled":false}
        ]).to_string(),
        ("patterns-put", "severities") => "[{\"name\":\"c\",\"regex\":\"1\",\"severity\":\"critical\",\"enabled\":true},{\"name\":\"h\",\"regex\":\"2\",\"severity\":\"high\",\"enabled\":true},{\"name\":\"m\",\"regex\":\"3\",\"severity\":\"medium\",\"enabled\":false},{\"name\":\"l\",\"regex\":\"4\",\"severity\":\"low\"},{\"name\":\"u\",\"regex\":\"5\",\"severity\":\"bogus\",\"enabled\":null},{\"name\":\"e\",\"regex\":\"\",\"severity\":\"\"}]".into(),
        ("patterns-put", "escapes") => "[{\"name\":\"<b>&\\u2028 'q'\",\"regex\":\"[<>&]\\\\d\",\"severity\":\"high\",\"enabled\":true}]".into(),
        ("patterns-put", "trailing") => "[{\"name\":\"t\",\"regex\":\"r\",\"severity\":\"low\",\"enabled\":true}] garbage".into(),
        ("patterns-put", _) => "[{\"id\":99,\"name\":\"ssn\",\"regex\":\"\\\\d{3}\",\"severity\":\"critical\",\"enabled\":true},{\"name\":\"card\",\"regex\":\"\\\\d{16}\",\"severity\":\"high\",\"enabled\":false}]".into(),
        ("anti-put", "defaults-body") => "{}".into(),
        ("anti-put", "null-lists") => "{\"display_name_enabled\":true,\"exclusion_domains\":null,\"exclusion_users\":null}".into(),
        ("anti-put", "empty-lists") => "{\"exclusion_domains\":[],\"exclusion_users\":[]}".into(),
        ("anti-put", "folded-keys") => "{\"Display_Name_Enabled\":true,\"LOOKALIKE_ENABLED\":true,\"Strict_Mode\":true,\"Exclusion_Domains\":[\"<x>&.test\"],\"unknown\":1}".into(),
        ("anti-put", "wrong-type") => "{\"strict_mode\":\"yes\"}".into(),
        ("anti-put", "bad-list") => "{\"exclusion_domains\":[1]}".into(),
        ("anti-put", "null-bool") => "{\"display_name_enabled\":null,\"strict_mode\":true}".into(),
        ("anti-put", "trailing") => "{\"strict_mode\":true} garbage".into(),
        ("anti-put", _) => "{\"display_name_enabled\":true,\"lookalike_enabled\":false,\"contact_graph_enabled\":true,\"strict_mode\":true,\"exclusion_domains\":[\"a.test\",\"b.test\"],\"exclusion_users\":[\"ceo@a.test\"]}".into(),
        _ => String::new(),
    };
    let query = match (action, label) {
        ("audit", "since") => "?since=2026-10-03T00:00:00Z",
        ("audit", "since-offset") => "?since=2026-10-03T12:00:00%2B02:00",
        ("audit", "since-fraction") => "?since=2026-10-03T10:00:00.5Z",
        ("audit", "since-nanos") => "?since=2026-10-03T12:00:00.123456999%2B02:00",
        ("audit", "since-next-micro") => "?since=2026-10-03T10:00:00.123457Z",
        ("audit", "since-comma") => "?since=2026-10-03T10:00:00,5Z",
        ("audit", "since-precision") => "?since=2026-10-03T10:00:00.1234567890Z",
        ("audit", "since-empty") => "?since=",
        ("audit", "since-day") => "?since=2026-02-30T10:00:00Z",
        ("audit", "since-semicolon") => "?since=2026-10-03T10:00:00Z;ignored",
        ("audit", "zero-since") => "?since=0001-01-01T00:00:00Z",
        ("audit", "bad-since") => "?since=yesterday",
        ("audit", "url-hash") => "?url_hash=hash-a",
        ("audit", "url-hash-since") => "?url_hash=hash-a&since=2026-10-04T00:00:00Z",
        ("audit", "limit") => "?limit=2",
        ("audit", "bad-limit") => "?limit=abc",
        ("audit", "zero-limit") => "?limit=0",
        ("audit", "negative-limit") => "?limit=-3",
        ("audit", "big-limit") => "?limit=101",
        ("audit", "max-limit") => "?limit=100",
        ("audit", "no-match") => "?url_hash=nothing",
        (_, "ignored-query") => "?x=%zz&limit=1",
        _ => "",
    };
    Req {
        path: pattern.to_string(),
        query: query.to_string(),
        body,
        headers: vec![],
    }
}

pub async fn snapshot(
    owner: &tokio_postgres::Client,
    _a: &Account,
    _b: &Account,
    _seed: &Seed,
) -> Result<Value, BoxError> {
    Ok(json!({
        "policies":super::rows(owner, "SELECT to_jsonb(p)::text FROM dlp_policies p ORDER BY priority, id").await?,
        "config":super::rows(owner, "SELECT to_jsonb(c)::text FROM system_config c WHERE key LIKE 'antiphish%' ORDER BY key").await?,
        "violations":super::rows(owner, "SELECT to_jsonb(v)::text FROM dlp_violations v ORDER BY id").await?,
        "clicks":super::rows(owner, "SELECT to_jsonb(a)::text FROM link_protect_audit a ORDER BY created_at DESC, id DESC").await?,
    }))
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let label = case.label;
    let action = case.action;
    if label == "denied" || (action == "audit" && label == "scoped") {
        return Ok(case.denied(
            effects,
            match action {
                "patterns-put" => "mail.security",
                "anti-put" => "security.write",
                "audit" => "audit.read",
                _ => MAIL_READ,
            },
        ));
    }
    if label == "ignored-query" {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    match action {
        "patterns-get" => {
            let mut items = Vec::new();
            for row in rows(&case.before["policies"])? {
                if row["is_pattern"] != true
                    || (label == "scoped"
                        && !row["domain_id"].is_null()
                        && row["domain_id"] != case.b.domain)
                {
                    continue;
                }
                let severity = match row["action"].as_str() {
                    Some("block") => "critical",
                    Some("quarantine") => "high",
                    Some("notify_admin") => "medium",
                    Some("warn") => "low",
                    _ => return Err("unknown policy action".into()),
                };
                items.push(
                    json!({"id":row["id"], "name":row["name"],"regex":row["regex_patterns"][0],
                                    "enabled":row["enabled"],"severity":severity}),
                );
            }
            Ok(Reply::json(200, json!(items)))
        }
        "patterns-put" => replace(case, effects),
        "anti-get" => anti_get(label),
        "anti-put" => anti_put(case, effects),
        "audit" => audit(case),
        _ => Err(format!("unrecognized DLP action {action}").into()),
    }
}

fn replace(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let patterns: &[(&str, &str, &str, bool)] = match case.label {
        "scoped" => {
            return Ok(Reply::problem(
                403,
                "scoped admins cannot modify global DLP patterns",
            ))
        }
        "violation-blocks" => return Ok(Reply::problem(500, "failed to clear patterns")),
        "invalid-json" | "empty-body" | "wrong-type" | "bad-field" | "bad-id" | "null"
        | "null-element" | "folded-keys" | "severities" | "trailing" => {
            return Ok(Reply::problem(400, "invalid JSON"))
        }
        "escapes" => &[("<b>&\u{2028} 'q'", r"[<>&]\d", "quarantine", true)],
        "empty-array" => &[],
        "all-severities" => &[
            ("one", " a ", "warn", true),
            ("two", "b", "notify_admin", false),
            ("three", "c", "quarantine", true),
            ("four", "d", "block", false),
        ],
        "success" | "repeat" => &[
            ("ssn", r"\d{3}", "block", true),
            ("card", r"\d{16}", "quarantine", false),
        ],
        label => return Err(format!("unspecified replacement {label}").into()),
    };
    let mut saved = Vec::new();
    for (priority, (name, regex, action, enabled)) in patterns.iter().enumerate() {
        let row = unique(&case.after["policies"], "name", &json!(name))?;
        let id = new_id(row, &case.before["policies"])?;
        let time = case.generated(&row["created_at"])?;
        saved.push(json!({"id":id,"name":name,"regex_patterns":[regex],"action":action,"enabled":enabled,
            "priority":priority,"domain_id":null,"is_pattern":true,"applies_to_all":true,"keywords":[],
            "blocked_file_types":[],"max_attachment_size":0,"min_confidence":0.7,
            "created_at":time,"updated_at":time}));
    }
    saved.extend(
        rows(&case.before["policies"])?
            .iter()
            .filter(|p| p["is_pattern"] == false)
            .cloned(),
    );
    effects.rows["policies"] = json!(saved);
    effects.receipt = Some("dlp.patterns.put");
    Ok(Reply::empty(200))
}

fn anti_get(label: &str) -> Result<Reply, BoxError> {
    let (display, lookalike, contact, strict, domains, users) = match label {
        "success" | "scoped" => (
            false,
            false,
            true,
            true,
            json!(["a.test", "b & c.test"]),
            json!(["ceo@a.test"]),
        ),
        "mixed" => (true, true, false, true, Value::Null, json!([])),
        "bad-list" => (
            false,
            true,
            true,
            false,
            json!([]),
            json!(["u@x.test", "", "<b>"]),
        ),
        "string-lists" | "defaults" => (true, true, true, false, json!([]), json!([])),
        _ => return Err(format!("unspecified anti-phishing read {label}").into()),
    };
    Ok(Reply::json(
        200,
        json!({"display_name_enabled":display,"lookalike_enabled":lookalike,
        "contact_graph_enabled":contact,"strict_mode":strict,"exclusion_domains":domains,"exclusion_users":users}),
    ))
}

fn anti_put(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let (display, contact, strict, domains, users) = match case.label {
        "empty-body" | "invalid-json" | "bad-list" | "wrong-type" | "folded-keys" | "null-bool"
        | "trailing" => return Ok(Reply::problem(400, "invalid JSON")),
        "empty-lists" => (false, false, false, json!([]), json!([])),
        "null-lists" => (true, false, false, Value::Null, Value::Null),
        "defaults-body" => (false, false, false, Value::Null, Value::Null),
        "overwrite" | "success" | "scoped" | "repeat" => (
            true,
            true,
            true,
            json!(["a.test", "b.test"]),
            json!(["ceo@a.test"]),
        ),
        label => return Err(format!("unspecified anti-phishing write {label}").into()),
    };
    let mut updated = Vec::new();
    for (key, value) in [
        ("antiphish_display_name", json!(display)),
        ("antiphish_lookalike", json!(false)),
        ("antiphish_contact_graph", json!(contact)),
        ("antiphish_strict_mode", json!(strict)),
        ("antiphish_exclusion_domains", domains),
        ("antiphish_exclusion_users", users),
    ] {
        let actual = unique(&case.after["config"], "key", &json!(key))?;
        let time = case.generated(&actual["updated_at"])?;
        let prior = rows(&case.before["config"])?
            .iter()
            .find(|r| r["key"] == key);
        let operation = if prior.is_some() { "update" } else { "insert" };
        let mut expected=prior.cloned()
            .unwrap_or_else(||json!({"key":key,"encrypted":false,"description":"anti-phish config","updated_by":null}));
        expected["value"] = value;
        expected["updated_at"] = time;
        updated.push(expected);
        effects.notify(
            "config_changed",
            json!({"key":key,"encrypted":false,"operation":operation}),
        );
    }
    updated.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
    effects.rows["config"] = Value::Array(updated);
    effects.receipt = Some("antiphish.put");
    Ok(Reply::empty(204))
}

fn audit(case: &Case<'_>) -> Result<Reply, BoxError> {
    let indices: &[usize] = match case.label {
        "since-semicolon" => return Ok(Reply::problem(400, "invalid query")),
        "bad-since" | "since-comma" | "since-precision" | "since-day" | "since-empty" => {
            return Ok(Reply::problem(400, "invalid since format, use RFC 3339"))
        }
        "empty" | "no-match" => &[],
        // Click 2 is stored at 10:00:00.123456Z. The bound is inclusive.
        "since" | "since-offset" | "since-nanos" => &[0, 1, 2],
        "since-fraction" | "since-next-micro" | "limit" => &[0, 1],
        "url-hash" => &[0, 2],
        "url-hash-since" => &[0],
        "success" | "zero-since" | "bad-limit" | "zero-limit" | "negative-limit" | "big-limit"
        | "max-limit" | "null-message" | "null-ip" => &[0, 1, 2, 3, 4],
        label => return Err(format!("unspecified click audit {label}").into()),
    };
    let mut result = vec![];
    for &i in indices {
        let mut click = unique(
            &case.before["clicks"],
            "id",
            &json!(case.seed.vars[format!("l{i}").as_str()]),
        )?
        .clone();
        if click["client_ip"].is_null() {
            click["client_ip"] = json!("");
        }
        let time = click["created_at"]
            .as_str()
            .ok_or("missing click date")?
            .parse::<jiff::Timestamp>()?;
        click["created_at"] = json!(time
            .to_zoned(jiff::tz::TimeZone::system())
            .strftime("%Y-%m-%dT%H:%M:%S%:z")
            .to_string()
            .replace("+00:00", "Z"));
        result.push(click);
    }
    let items = if result.is_empty() {
        Value::Null
    } else {
        Value::Array(result)
    };
    Ok(Reply::json(
        200,
        json!({"count":indices.len(),"items":items}),
    ))
}
