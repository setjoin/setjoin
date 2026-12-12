//! Live domain contracts. Seed above concurrent sequence offsets and
//! exercise the original IDs directly, including padded route parameters.
use super::terms::Case;
use super::{terms::RequestCheck, Effects};
use crate::common::BoxError;
use serde_json::{json, Value};

const EFFECTS: &str = "SELECT j FROM (SELECT 1 k, id, to_jsonb(d)::text j FROM domains d UNION ALL SELECT 2, id, (to_jsonb(p)-'id')::text FROM dlp_policies p WHERE domain_id IS NOT NULL) x ORDER BY k, id";
const NEXT_ID: &str = "SELECT setval(pg_get_serial_sequence('domains','id'), 9000000400, false)";
const RENAME: &str = "UPDATE domains SET name='host-a.test' WHERE id={a_domain}; UPDATE domains SET name='host-b.test' WHERE id={b_domain}";
const COLS: &str = "INSERT INTO domains(id,name,is_primary,is_local,catch_all_mailbox_id,dkim_selector,dkim_key_expires_at,spf_record,dmarc_policy,dmarc_rua,dmarc_ruf,mta_sts_policy,max_message_bytes,quota_bytes,created_at,updated_at) VALUES ";
const FULL: &str = "(9000000301,'full.test',false,true,{a_mailbox},'sel1','2026-10-05 10:00:00+00','v=spf1 <a> & -all','quarantine','mailto:rua@full.test','mailto:ruf@full.test','testing',1048576,2097152,'2026-10-01 10:00:00+00','2026-10-01 10:00:00+00')";
const PLAIN: &str = "(9000000302,'plain.test',false,false,NULL,NULL,NULL,NULL,'none',NULL,NULL,'none',52428800,NULL,'2026-10-01 11:00:00+00','2026-10-01 11:00:00+00')";
const PRIMARY: &str = "(9000000303,'primary.test',true,true,NULL,'sel2',NULL,'v=spf1 -all','reject',NULL,NULL,'enforce',52428800,NULL,'2026-10-01 12:00:00+00','2026-10-01 12:00:00+00')";
const EMPTYSTR: &str = "(9000000304,'empties.test',false,true,NULL,'','2026-10-06 10:00:00+00','','none','','','none',52428800,NULL,'2026-10-01 13:00:00+00','2026-10-01 13:00:00+00')";

fn base(method: &'static str, pattern: &'static str, perm: &'static str) -> Case {
    Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        headers: vec![],
        seed: vec![RENAME.into(), NEXT_ID.into()],
        cleanup: vec![
            "DELETE FROM dlp_policies WHERE name LIKE 'p9%'".into(),
            "UPDATE domains SET catch_all_mailbox_id=NULL WHERE id BETWEEN 9000000000 AND 9000009999".into(),
            "DELETE FROM domains WHERE id BETWEEN 9000000000 AND 9000009999 AND id NOT IN ({a_domain},{b_domain})".into(),
            // Hand the sequence back to where the remaining rows put it, not to a fixed 100.
            "SELECT setval(pg_get_serial_sequence('domains','id'), COALESCE((SELECT max(id) FROM domains WHERE id<9000000000), 1))".into(),
        ],
        effects: EFFECTS,
        table: "domains",
        channels: vec![],
    }
}
pub(super) fn specs(action: &str, label: &str) -> Option<Case> {
    let mut c = match action {
        "domains-list" => base("GET", "/admin/domains", "domains.read"),
        "domains-get" => base("GET", "/admin/domains/{id}", "domains.read"),
        "domains-create" => base("POST", "/admin/domains", "domains.write"),
        "domains-update" => base("PUT", "/admin/domains/{id}", "domains.write"),
        "domains-delete" => base("DELETE", "/admin/domains/{id}", "domains.write"),
        _ => return None,
    };
    let rows = format!("{COLS}{FULL},{PLAIN},{PRIMARY},{EMPTYSTR}");
    match action {
        "domains-list" => {
            c.seed.push(rows);
            match label {
                "success" | "denied" | "scoped" | "scoped-own" => {}
                "ignored-query" => c.query = "?limit=1&x=%zz&q=%00".into(),
                _ => return None,
            }
        }
        "domains-get" => {
            c.seed.push(rows);
            c.fill = vec!["9000000301".into()];
            match label {
                "success" | "denied" => {}
                "scoped" => c.fill = vec!["9000000302".into()],
                "scoped-own" => c.fill = vec!["{a_domain}".into()],
                "own-null-columns" => c.fill = vec!["{a_domain}".into()],
                "plain-null-columns" => c.fill = vec!["9000000302".into()],
                "primary" => c.fill = vec!["9000000303".into()],
                "empty-strings" => c.fill = vec!["9000000304".into()],
                "missing" => c.fill = vec!["999999".into()],
                "zero" => c.fill = vec!["0".into()],
                "negative" => c.fill = vec!["-4".into()],
                "plus" => c.fill = vec!["%2B9000000301".into()],
                "padded" => c.fill = vec!["09000000301".into()],
                "word" => c.fill = vec!["abc".into()],
                "float" => c.fill = vec!["1.5".into()],
                "huge" => c.fill = vec!["99999999999999999999".into()],
                "ignored-query" => c.query = "?x=%zz".into(),
                _ => return None,
            }
        }
        "domains-create" => {
            let ok = r#"{"name":"new-domain.test","isLocal":true,"isPrimary":false,"dmarcPolicy":"reject","mtaStsPolicy":"enforce","maxMessageBytes":1000,"quotaBytes":5000}"#;
            c.body = ok.into();
            let named = |n: &str| format!("{{\"name\":{n}}}");
            match label {
                "success" | "denied" | "scoped" => {}
                "repeat" => {}
                "defaults" => c.body = named("\"defaults.test\""),
                "primary" => c.body = r#"{"name":"first-primary.test","isPrimary":true}"#.into(),
                "primary-conflict" => {
                    c.seed.push(format!("{COLS}{PRIMARY}"));
                    c.body = r#"{"name":"second-primary.test","isPrimary":true}"#.into();
                }
                "duplicate" => {
                    c.seed.push(format!("{COLS}{PLAIN}"));
                    c.body = named("\"plain.test\"");
                }
                "duplicate-case" => {
                    c.seed.push(format!("{COLS}{PLAIN}"));
                    c.body = named("\"  PLAIN.Test \"");
                }
                "canonical" => c.body = named("\"  Mixed-Case.Example.TEST  \""),
                "folded" => c.body = r#"{"NAME":"folded.test","ISLOCAL":false,"MaxMessageBytes":7,"QUOTABYTES":9}"#.into(),
                "duplicate-key" => c.body = r#"{"name":"first.test","name":"second.test"}"#.into(),
                "null-fields" => c.body = r#"{"name":"nulls.test","isLocal":null,"dmarcPolicy":null,"maxMessageBytes":null,"quotaBytes":null}"#.into(),
                "unknown-key" => c.body = r#"{"name":"unknown.test","extra":{"a":[1]}}"#.into(),
                "max-zero" => c.body = r#"{"name":"zero.test","maxMessageBytes":0}"#.into(),
                "max-negative" => c.body = r#"{"name":"neg.test","maxMessageBytes":-5}"#.into(),
                "empty-policies" => c.body = r#"{"name":"empties.example","dmarcPolicy":"","mtaStsPolicy":""}"#.into(),
                "bad-dmarc" => c.body = r#"{"name":"baddmarc.test","dmarcPolicy":"bogus"}"#.into(),
                "bad-mta" => c.body = r#"{"name":"badmta.test","mtaStsPolicy":"bogus"}"#.into(),
                "idn-tld" => c.body = named("\"club.XN--P1AI\""),
"short-tld" => c.body = named("\"club.a\""),
"short-punycode" => c.body = named("\"club.xn--a\""),
"numeric-tld" => c.body = named("\"digits.b1\""),
                "bad-json" => c.body = "{\"name\":".into(),
                "empty-body" => c.body = String::new(),
                "null-body" => c.body = "null".into(),
                "array-body" => c.body = "[1]".into(),
                "string-body" => c.body = "\"x\"".into(),
                "missing-name" => c.body = r#"{"isLocal":true}"#.into(),
                "empty-name" => c.body = named("\"\""),
                "blank-name" => c.body = named("\"   \""),
                "name-number" => c.body = named("5"),
                "no-dot" => c.body = named("\"localhost\""),
                "bad-char" => c.body = named("\"un_der.test\""),
                "hyphen-edge" => c.body = named("\"-lead.test\""),
                "hyphen-trail" => c.body = named("\"trail-.test\""),
                "empty-label" => c.body = named("\"a..test\""),
                "trailing-dot" => c.body = named("\"a.test.\""),
                "long-label" => c.body = named(&format!("\"{}.test\"", "a".repeat(64))),
                "long-name" => c.body = named(&format!("\"{}.test\"", vec!["a".repeat(60); 5].join("."))),
                "control-char" => c.body = named("\"a\\u0001b.test\""),
                "unicode" => c.body = named("\"b\\u00fccher.test\""),
                "turkish-dotted-i" => c.body = named("\"\\u0130stanbul.test\""),
                "kelvin" => c.body = named("\"\\u212Aelvin.test\""),
                "bool-string" => c.body = r#"{"name":"x.test","isLocal":"yes"}"#.into(),
                "max-float" => c.body = r#"{"name":"x.test","maxMessageBytes":1.5}"#.into(),
                "max-whole-float" => c.body = r#"{"name":"x.test","maxMessageBytes":1.0}"#.into(),
                "max-string" => c.body = r#"{"name":"x.test","maxMessageBytes":"5"}"#.into(),
                "max-huge" => c.body = r#"{"name":"x.test","maxMessageBytes":99999999999999999999}"#.into(),
                "quota-negative" => c.body = r#"{"name":"quota.test","quotaBytes":-1}"#.into(),
                "trailing-data" => c.body = format!("{ok} {{\"x\":1}}"),
                "trailing-junk" => c.body = format!("{ok} garbage"),
                "oversize" => c.body = format!("{{\"name\":\"n.test\",\"x\":\"{}\"}}", "a".repeat((1 << 20) + 16)),
                _ => return None,
            }
        }
        "domains-update" => {
            c.seed.push(rows);
            c.fill = vec!["9000000301".into()];
            c.body = r#"{"name":"renamed.test","isLocal":false,"dmarcPolicy":"reject","mtaStsPolicy":"enforce","maxMessageBytes":2000,"quotaBytes":3000}"#.into();
            match label {
                "success" | "denied" | "repeat" => {}
                "scoped" => c.fill = vec!["9000000302".into()],
                "scoped-own" => c.fill = vec!["{a_domain}".into()],
                "name-only" => c.body = r#"{"name":"  Only-Name.TEST "}"#.into(),
                "is-local" => c.body = r#"{"isLocal":false}"#.into(),
                "primary" => c.body = r#"{"isPrimary":true}"#.into(),
                "primary-conflict" => {
                    c.fill = vec!["9000000302".into()];
                    c.body = r#"{"isPrimary":true}"#.into();
                }
                "catch-all" => c.body = r#"{"catchAllMailboxId":{a_mailbox}}"#.into(),
                "catch-all-missing" => c.body = r#"{"catchAllMailboxId":999999}"#.into(),
                "catch-all-zero" => c.body = r#"{"catchAllMailboxId":0}"#.into(),
                "policies" => c.body = r#"{"dmarcPolicy":"none","mtaStsPolicy":"none"}"#.into(),
                "bad-dmarc" => c.body = r#"{"dmarcPolicy":"bogus"}"#.into(),
                "bad-mta" => c.body = r#"{"mtaStsPolicy":"bogus"}"#.into(),
                "max-zero" => c.body = r#"{"maxMessageBytes":0}"#.into(),
                "max-negative" => c.body = r#"{"maxMessageBytes":-1}"#.into(),
                "quota-zero" => c.body = r#"{"quotaBytes":0}"#.into(),
                "folded" => c.body = r#"{"NAME":"folded.test","ISLOCAL":false,"catchAllMailboxId":{a_mailbox},"MAXMESSAGEBYTES":9}"#.into(),
                "null-fields" => c.body = r#"{"name":null,"isLocal":null,"quotaBytes":null}"#.into(),
                "null-then-value" => c.body = r#"{"name":null,"maxMessageBytes":11}"#.into(),
                "empty-strings" => c.body = r#"{"dmarcPolicy":"","mtaStsPolicy":""}"#.into(),
                "empty-strings-and-int" => c.body = r#"{"dmarcPolicy":"","quotaBytes":42}"#.into(),
                "no-fields" => c.body = "{}".into(),
                "unknown-only" => c.body = r#"{"extra":1}"#.into(),
                "empty-name" => c.body = r#"{"name":""}"#.into(),
                "invalid-name" => c.body = r#"{"name":"nodot"}"#.into(),
                "invalid-name-first" => c.body = r#"{"name":"bad_.test","maxMessageBytes":5}"#.into(),
                "duplicate-name" => c.body = r#"{"name":"plain.test"}"#.into(),
                "numeric-tld" => c.body = r#"{"name":"digits.b1"}"#.into(),
                "kelvin" => c.body = r#"{"name":"\u212Aelvin.test"}"#.into(),
                "bad-json" => c.body = "{\"name\":".into(),
                "empty-body" => c.body = String::new(),
                "null-body" => c.body = "null".into(),
                "array-body" => c.body = "[1]".into(),
                "bool-string" => c.body = r#"{"isLocal":"no"}"#.into(),
                "max-float" => c.body = r#"{"maxMessageBytes":1.5}"#.into(),
                "missing" => c.fill = vec!["999999".into()],
                "missing-bad-body" => {
                    c.fill = vec!["999999".into()];
                    c.body = "{".into();
                }
                "missing-no-fields" => {
                    c.fill = vec!["999999".into()];
                    c.body = "{}".into();
                }
                "bad-id" => c.fill = vec!["abc".into()],
                "bad-id-bad-json" => {
                    c.fill = vec!["abc".into()];
                    c.body = "{".into();
                }
                "zero-id" => c.fill = vec!["0".into()],
                "negative-id" => c.fill = vec!["-3".into()],
                "plus-id" => c.fill = vec!["%2B9000000301".into()],
                "padded-id" => c.fill = vec!["09000000301".into()],
                "huge-id" => c.fill = vec!["99999999999999999999".into()],
                "oversize" => c.body = format!("{{\"name\":\"n.test\",\"x\":\"{}\"}}", "a".repeat((1 << 20) + 16)),
                "others-untouched" => {}
                _ => return None,
            }
        }
        "domains-delete" => {
            c.seed.push(rows);
            c.fill = vec!["9000000301".into()];
            match label {
                "success" | "denied" | "repeat" | "others-untouched" => {}
                "scoped" => c.fill = vec!["9000000302".into()],
                "scoped-own" => c.fill = vec!["{a_domain}".into()],
                "missing" => c.fill = vec!["999999".into()],
                "with-users" => c.fill = vec!["{a_domain}".into()],
                "with-cascade-rows" => {
                    c.seed.push(
                        "INSERT INTO dlp_policies(domain_id,name) VALUES (9000000302,'p9000000302')".into(),
                    );
                    c.fill = vec!["9000000302".into()];
                }
                "bad-id" => c.fill = vec!["abc".into()],
                "zero-id" => c.fill = vec!["0".into()],
                "negative-id" => c.fill = vec!["-3".into()],
                "plus-id" => c.fill = vec!["%2B9000000301".into()],
                "padded-id" => c.fill = vec!["09000000301".into()],
                "huge-id" => c.fill = vec!["99999999999999999999".into()],
                _ => return None,
            }
        }
        _ => return None,
    }
    Some(c)
}

const FIELDS: &[(&str, &str)] = &[
    ("name", "name"),
    ("isPrimary", "is_primary"),
    ("isLocal", "is_local"),
    ("catchAllMailboxId", "catch_all_mailbox_id"),
    ("dmarcPolicy", "dmarc_policy"),
    ("mtaStsPolicy", "mta_sts_policy"),
    ("maxMessageBytes", "max_message_bytes"),
    ("quotaBytes", "quota_bytes"),
];

fn domain(row: &Value) -> Value {
    let mut value = json!({"id":row["id"]});
    for &(api, column) in FIELDS.iter().chain(
        [
            ("dkimSelector", "dkim_selector"),
            ("dmarcRua", "dmarc_rua"),
            ("dmarcRuf", "dmarc_ruf"),
            ("spfRecord", "spf_record"),
        ]
        .iter(),
    ) {
        let field = &row[column];
        if !field.is_null() && field != "" {
            value[api] = field.clone();
        }
    }
    for (api, col) in [
        ("createdAt", "created_at"),
        ("dkimKeyExpiresAt", "dkim_key_expires_at"),
    ] {
        if let Some(t) = row[col].as_str() {
            value[api] = json!(t.replace('T', " ").replace("+00:00", "+00"));
        }
    }
    value
}

impl RequestCheck<'_> {
    pub(super) async fn domains(&self, state: &mut Value, e: &mut Effects) -> Result<(), BoxError> {
        let Self {
            reply,
            actor,
            label,
            action,
            ..
        } = self;
        let (action, label) = (*action, *label);
        let rows = state.as_array_mut().ok_or("domain records")?;
        let create = action == "domains-create";
        let error = |status, reason: &str| {
            reply.problem(&setjoin_conformance::check::problem(
                status, self.path, reason,
            ))
        };
        let delete = action == "domains-delete";
        if action == "domains-list" {
            let mut list: Vec<_> = rows
                .iter()
                .filter(|v| match label {
                    "scoped" => v["id"] == actor.b_domain,
                    "scoped-own" => v["id"] == actor.a_domain,
                    _ => true,
                })
                .map(domain)
                .collect();
            list.sort_by_key(|row| {
                (
                    row["isPrimary"] == false,
                    row["name"].as_str().map(str::to_owned),
                )
            });
            return reply.expect(200, &json!(list));
        }
        match label {
            "scoped" => {
                return error(
                    403,
                    if create {
                        "scoped admins cannot create domains"
                    } else {
                        "access denied: domain not in scope"
                    },
                )
            }
            "word" | "float" | "huge" | "bad-id" | "bad-id-bad-json" | "huge-id" => {
                return error(400, "invalid domain id")
            }
            "empty-name" if create => return error(400, "domain name is required"),
            "missing-name" => return error(400, "domain name is required"),
            "blank-name" | "empty-name" => return error(400, "domain must not be empty"),
            "no-dot" | "invalid-name" => return error(400, "domain must contain at least one dot"),
            "bad-char" | "invalid-name-first" | "unicode" | "turkish-dotted-i" | "kelvin" => {
                return error(400, "domain label contains invalid character")
            }
            "hyphen-edge" => return error(400, "domain label starts with hyphen"),
            "hyphen-trail" => return error(400, "domain label ends with hyphen"),
            "empty-label" | "trailing-dot" => return error(400, "domain label must not be empty"),
            "long-label" => return error(400, "domain label exceeds 63 characters"),
            "long-name" => return error(400, "domain exceeds 253 characters"),
            "control-char" => return error(400, "domain contains control character"),
            "numeric-tld" | "short-tld" | "short-punycode" => {
                return error(400, "invalid domain suffix")
            }
            "bad-dmarc" | "bad-mta" => return error(400, "invalid domain policy"),
            "null-fields" if !create => return error(400, "no fields to update"),
            "empty-strings" if !create && action == "domains-update" => {
                return error(400, "no fields to update")
            }
            "no-fields" | "missing-no-fields" => return error(400, "no fields to update"),
            "bad-json" | "empty-body" | "null-body" | "array-body" | "string-body"
            | "name-number" | "bool-string" | "max-float" | "max-whole-float" | "max-string"
            | "max-huge" | "oversize" | "folded" | "duplicate-key" | "unknown-key"
            | "unknown-only" | "trailing-data" | "trailing-junk" | "missing-bad-body" => {
                return error(400, "invalid JSON")
            }
            "missing" | "zero" | "negative" | "zero-id" | "negative-id" => {
                if action != "domains-get" {
                    e.commands.push(if delete {
                        "domain_delete"
                    } else {
                        "domain_update"
                    });
                }
                return error(404, "domain not found");
            }
            "repeat" if delete && self.again => {
                e.commands.push("domain_delete");
                return error(404, "domain not found");
            }
            "primary" if action == "domains-update" => return error(409, "domain already exists"),
            "repeat" if create && self.again => return error(409, "domain already exists"),
            "duplicate" | "duplicate-case" | "duplicate-name" | "primary-conflict" => {
                return error(409, "domain already exists")
            }
            "scoped-own" if delete => return error(500, "database error"),
            "with-users" | "catch-all-missing" | "catch-all-zero" => {
                return error(500, "database error")
            }
            _ => {}
        }
        let id = if create {
            9_000_000_400_i64
        } else {
            self.case
                .fill
                .first()
                .ok_or("domain id")?
                .trim_start_matches("%2B")
                .parse()?
        };
        if delete {
            reply.empty(204)?;
            rows.retain(|v| v["id"] != id && v["domain_id"] != id);
            e.commands.push("domain_delete");
            return Ok(());
        }
        if action == "domains-get" {
            return reply.expect(
                200,
                &domain(rows.iter().find(|d| d["id"] == id).ok_or("seed domain")?),
            );
        }
        let body: Value = serde_json::from_str(&self.case.body)?;
        let saved = self
            .after
            .as_array()
            .and_then(|r| r.iter().find(|row| row["id"] == id))
            .ok_or("missing saved domain")?;
        let now = self.window.timestamp(&saved["updated_at"]).await?;
        if create {
            reply.expect(201, &json!({"id":id}))?;
            e.commands.push("domain_create");
            rows.push(json!({"id":id,"is_primary":false,"is_local":false,"catch_all_mailbox_id":null,"dkim_key_expires_at":null,
      "dkim_private_key_enc":null,"dkim_selector":null,"dmarc_pct":100,"dmarc_policy":"none","dmarc_rua":null,"dmarc_ruf":null,
      "max_message_bytes":52428800,"mta_sts_policy":"none","quota_bytes":null,"sandbox_action":"quarantine",
      "sandbox_enabled":false,"sandbox_file_types":"*","spf_record":null,"created_at":now}));
        } else {
            reply.empty(204)?;
            e.commands.push("domain_update");
        }
        let expected = rows
            .iter_mut()
            .find(|d| d["id"] == id)
            .ok_or("seed domain")?;
        expected["updated_at"] = now;
        for &(api, col) in FIELDS {
            let value = &body[api];
            if value.is_null() || value == "" {
                continue;
            }
            if create && api == "maxMessageBytes" && value.as_i64().is_some_and(|n| n <= 0) {
                continue;
            }
            expected[col] = if api == "name" {
                json!(value.as_str().ok_or("name")?.trim().to_ascii_lowercase())
            } else {
                value.clone()
            };
        }
        Ok(())
    }
}
