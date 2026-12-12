//! Health-check streaks include rows whose details are NULL. Compare JSONB
//! config values as database text to catch decimal precision loss.
use super::terms::Case;
use super::{terms::RequestCheck, Effects};
use crate::common::BoxError;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const EFFECTS: &str = "SELECT j FROM (SELECT 1 k, check_name n, to_jsonb(a)::text j FROM health_alerts a WHERE check_name LIKE 'plat5-%' UNION ALL SELECT 2, key, (to_jsonb(c)||jsonb_build_object('value',c.value::text))::text FROM system_config c WHERE key LIKE 'hc%' OR key LIKE 'alert%') x ORDER BY k, n COLLATE \"C\"";
const CLEAR: &str = "DELETE FROM health_history WHERE check_name='minio_connectivity'; DELETE FROM health_alerts WHERE check_name='minio_connectivity'";
const CONFIG_CLEANUP: &str = "DELETE FROM system_config WHERE key LIKE 'plat5%'; DELETE FROM system_config WHERE (key LIKE 'hc%' OR key LIKE 'alert%') AND description IS DISTINCT FROM (SELECT description FROM (VALUES ('x')) v(description) WHERE false) AND key NOT IN ('alert_email_addresses','alert_min_consecutive','hc_auth_fail_error','hc_auth_fail_warn','hc_consec_fail_window_min','hc_crash_window_min','hc_db_size_error_gb','hc_db_size_warn_gb','hc_dkim_expiry_error_days','hc_dkim_expiry_warn_days','hc_outbound_queue_age_error_min','hc_outbound_queue_age_warn_min','hc_outbound_queue_error','hc_outbound_queue_warn','hc_replication_lag_error_sec','hc_replication_lag_warn_sec')";
/// The schema's own rows are restored to their seeded values after a case rewrote them.
const RESTORE: &str = "UPDATE system_config SET value='\"3\"'::jsonb WHERE key='alert_min_consecutive'; UPDATE system_config SET value='\"\"'::jsonb WHERE key='alert_email_addresses'; UPDATE system_config SET value='\"100\"'::jsonb WHERE key='hc_db_size_warn_gb'";
const LEAVE_SEEDED: &str = "UPDATE system_config SET value='\"3\"'::jsonb WHERE key='alert_min_consecutive'; UPDATE system_config SET value='\"\"'::jsonb WHERE key='alert_email_addresses'; UPDATE system_config SET value='\"80\"'::jsonb WHERE key='hc_db_size_warn_gb'";

fn history(null_minutes_ago: i64) -> String {
    let rows = [
        // disk: four newest errors after an ok.
        ("plat5-disk", "10:00:00", "ok", "fine"),
        ("plat5-disk", "10:01:00", "error", "e1"),
        ("plat5-disk", "10:02:00", "error", "e2"),
        ("plat5-disk", "10:03:00", "error", "e3"),
        ("plat5-disk", "10:04:00", "error", "disk <full> & \u{2028}"),
        // mail: only two errors.
        ("plat5-mail", "10:05:00", "error", "m1"),
        ("plat5-mail", "10:06:00", "error", "m2"),
        // dns: newest is ok, so no streak.
        ("plat5-dns", "10:00:30", "error", "d1"),
        ("plat5-dns", "10:01:30", "error", "d2"),
        ("plat5-dns", "10:02:30", "error", "d3"),
        ("plat5-dns", "10:07:00", "ok", "back"),
        // empty details are omitted from the output.
        ("plat5-empty", "10:08:00", "error", ""),
        ("plat5-empty", "10:09:00", "error", ""),
        ("plat5-empty", "10:10:00", "error", ""),
        // exactly three errors, the acknowledged one.
        ("plat5-acked", "10:11:00", "error", "a1"),
        ("plat5-acked", "10:12:00", "error", "a2"),
        ("plat5-acked", "10:13:00", "error", "a3"),
        // a warn in the middle breaks the streak.
        ("plat5-warn", "10:14:00", "error", "w1"),
        ("plat5-warn", "10:15:00", "warn", "w2"),
        ("plat5-warn", "10:16:00", "error", "w3"),
        ("plat5-warn", "10:17:00", "error", "w4"),
    ];
    let ago = |t: &str| {
        let minutes: i64 = t[3..5].parse().unwrap_or(0);
        format!("now() - interval '{} minutes'", 40 - minutes)
    };
    let values: Vec<String> = rows
        .iter()
        .map(|(n, t, s, d)| format!("({},'{n}','{s}','{d}')", ago(t)))
        .collect();
    format!(
        "INSERT INTO health_history(checked_at,check_name,status,details) VALUES {}, (now() - interval '{{n0}} minutes','plat5-null','error',NULL),(now() - interval '{{n1}} minutes','plat5-null','error',NULL),(now() - interval '{{n2}} minutes','plat5-null','error',NULL); INSERT INTO health_alerts(check_name,alert_sent_at,suppressed,acknowledged_at,created_at,updated_at) VALUES ('plat5-acked','2026-10-01 11:00:00+00',true,'2026-10-01 11:30:00+00','2026-10-01 11:00:00+00','2026-10-01 11:30:00+00'),('plat5-disk','2026-10-01 10:30:00+00',false,NULL,'2026-10-01 10:30:00+00','2026-10-01 10:30:00+00')",
        values.join(",")
    )
    .replace("{n0}", &null_minutes_ago.to_string())
    .replace("{n1}", &(null_minutes_ago - 1).to_string())
    .replace("{n2}", &(null_minutes_ago - 2).to_string())
}

fn base(method: &'static str, pattern: &'static str, perm: &'static str) -> Case {
    Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        headers: vec![],
        seed: vec![CLEAR.into(), RESTORE.into()],
        cleanup: vec![
            "DELETE FROM health_history WHERE check_name LIKE 'plat5-%'".into(),
            "DELETE FROM health_alerts WHERE check_name LIKE 'plat5-%'".into(),
            CONFIG_CLEANUP.into(),
            LEAVE_SEEDED.into(),
        ],
        effects: EFFECTS,
        table: "health_alerts",
        channels: vec![],
    }
}

pub fn specs(action: &str, label: &str) -> Option<Case> {
    let mut c = match action {
        "alerts-list" => base("GET", "/admin/alerts", "audit.read"),
        "alerts-ack" => base("POST", "/admin/alerts/ack", "security.write"),
        "alerts-unsuppress" => base("POST", "/admin/alerts/unsuppress", "security.write"),
        "alerts-config-get" => base("GET", "/admin/alerts/config", "audit.read"),
        "alerts-config-set" => base("PUT", "/admin/alerts/config", "security.write"),
        _ => return None,
    };
    match action {
        "alerts-list" => {
            // Move the nullable streak before and between other rows as well as after them.
            let null_age = match label {
                "scan-failure-first" => 22,
                "scan-failure-middle" => 33,
                _ => 55,
            };
            if label != "empty" {
                c.seed.push(history(null_age));
            }
            match label {
                "success"
                | "empty"
                | "denied"
                | "scoped"
                | "scan-failure-first"
                | "scan-failure-middle" => {}
                "ignored-query" => c.query = "?limit=1&x=%zz".into(),
                "minio-streak" => {
                    // A streak made of a worker-style check with a long error text.
                    c.seed.push("INSERT INTO health_history(checked_at,check_name,status,details) VALUES (now() - interval '3 minutes','plat5-long','error','x'),(now() - interval '2 minutes','plat5-long','error','y'),(now() - interval '1 minute','plat5-long','error','z')".into());
                }
                _ => return None,
            }
        }
        "alerts-ack" | "alerts-unsuppress" => {
            c.seed.push("INSERT INTO health_alerts(check_name,alert_sent_at,suppressed,acknowledged_at,created_at,updated_at) VALUES ('plat5-existing','2026-10-01 11:00:00+00',false,NULL,'2026-10-01 11:00:00+00','2026-10-01 11:00:00+00'),('plat5-held','2026-10-01 11:00:00+00',true,'2026-10-01 11:30:00+00','2026-10-01 11:00:00+00','2026-10-01 11:30:00+00')".into());
            let named = |n: &str| format!("{{\"checkName\":{n}}}");
            c.body = named("\"plat5-new\"");
            match label {
                "success" | "denied" | "scoped" | "repeat" => {}
                "existing" => c.body = named("\"plat5-existing\""),
                "held" => c.body = named("\"plat5-held\""),
                "folded" => c.body = r#"{"CHECKNAME":"plat5-folded"}"#.into(),
                "unknown-key" => {
                    c.body = r#"{"checkName":"plat5-extra","x":[1,{"a":null}]}"#.into()
                }
                "duplicate-key" => {
                    c.body = r#"{"checkName":"plat5-first","checkName":"plat5-second"}"#.into()
                }
                "trailing-data" => c.body = r#"{"checkName":"plat5-trail"} {"x":1}"#.into(),
                "trailing-junk" => c.body = r#"{"checkName":"plat5-junk"} garbage"#.into(),
                "escaped" => c.body = named("\"plat5-<a>&\\u2028\""),
                "long-name" => c.body = named(&format!("\"plat5-{}\"", "n".repeat(5000))),
                "bad-json" => c.body = "{\"checkName\":".into(),
                "empty-body" => c.body = String::new(),
                "null-body" => c.body = "null".into(),
                "array-body" => c.body = "[1]".into(),
                "string-body" => c.body = "\"x\"".into(),
                "missing" => c.body = "{}".into(),
                "empty-name" => c.body = named("\"\""),
                "null-name" => c.body = named("null"),
                "number-name" => c.body = named("5"),
                "nul-name" => c.body = named("\"plat5-a\\u0000b\""),
                "null-then-value" => c.body = r#"{"checkName":null,"checkName":"plat5-nv"}"#.into(),
                "value-then-null" => c.body = r#"{"checkName":"plat5-vn","checkName":null}"#.into(),
                _ => return None,
            }
            if action == "alerts-unsuppress" && label == "success" {
                c.body = named("\"plat5-held\"");
            }
        }
        "alerts-config-get" => {
            let seeds = "INSERT INTO system_config(key,value,description,updated_at) VALUES ('hc_plat5_string','\"v\"','d','2026-10-01 10:00:00+00'),('hc_plat5_number','12.50','d','2026-10-01 10:00:00+00'),('alert_plat5_object','{\"b\":[1,2,{\"c\":null}],\"a\":\"<x>\"}','d','2026-10-01 10:00:00+00'),('alert_plat5_null','null','d','2026-10-01 10:00:00+00'),('alert_plat5_bool','true','d','2026-10-01 10:00:00+00'),('hcXplat5_wild','\"w\"','d','2026-10-01 10:00:00+00'),('alertXplat5_wild','\"w\"','d','2026-10-01 10:00:00+00'),('hc','\"short\"','d','2026-10-01 10:00:00+00'),('hc_','\"just-prefix\"','d','2026-10-01 10:00:00+00'),('plat5_hc_other','\"not-listed\"','d','2026-10-01 10:00:00+00'),('hc_plat5_unicode','\"\u{e9}\u{2028}\"','d','2026-10-01 10:00:00+00')";
            c.seed.push(seeds.into());
            match label {
                "success" | "denied" | "scoped" => {}
                "read-failure" => {
                    c.seed.push("ALTER TABLE system_config ALTER COLUMN value DROP NOT NULL; INSERT INTO system_config(key,value) VALUES ('hc_plat5_decode_failure',NULL)".into());
                    c.cleanup.insert(
                        0,
                        "ALTER TABLE system_config ALTER COLUMN value SET NOT NULL".into(),
                    );
                    c.cleanup.insert(
                        0,
                        "DELETE FROM system_config WHERE key='hc_plat5_decode_failure'".into(),
                    );
                }
                "defaults-only" => {
                    c.seed.pop();
                }
                "ignored-query" => c.query = "?prefix=hc&x=%zz".into(),
                _ => return None,
            }
            c.table = "system_config";
        }
        "alerts-config-set" => {
            c.table = "system_config";
            c.seed.push("INSERT INTO system_config(key,value,description,updated_at) VALUES ('hc_plat5_existing','\"old\"','keep this description','2026-10-01 10:00:00+00')".into());
            c.body = r#"{"hc_plat5_a":"text","hc_plat5_existing":"new","alert_plat5_b":5}"#.into();
            match label {
                "success" | "denied" | "scoped" | "repeat" => {}
                "numbers" => c.body = r#"{"hc_plat5_int":1,"hc_plat5_float":1.0,"hc_plat5_exp":1e2,"hc_plat5_small":0.000001,"hc_plat5_tiny":1e-7,"hc_plat5_big":100000000000000000000,"hc_plat5_huge":1e21,"hc_plat5_neg":-12.5,"hc_plat5_negzero":-0,"hc_plat5_longfrac":0.1234567890123456789,"hc_plat5_maxint":9223372036854775807}"#.into(),
                "structures" => c.body = r#"{"hc_plat5_obj":{"z":1,"a":{"y":[1,2.0,"s",null,true]}},"hc_plat5_arr":[3,2,1],"hc_plat5_null":null,"hc_plat5_bool":false,"hc_plat5_str":"<a>& é"}"#.into(),
                "empty-object" => c.body = "{}".into(),
                "null-body" => c.body = "null".into(),
                "overwrite-defaults" => c.body = r#"{"alert_min_consecutive":"5","alert_email_addresses":"a@b.test","hc_db_size_warn_gb":90}"#.into(),
                "duplicate-key" => c.body = r#"{"hc_plat5_dup":1,"hc_plat5_dup":2}"#.into(),
                "bad-key" => c.body = r#"{"password_min_length":3}"#.into(),
                "mixed-bad-key" => c.body = r#"{"hc_plat5_ok":1,"identity_source":"x"}"#.into(),
                "uppercase-prefix" => c.body = r#"{"HC_plat5_up":1}"#.into(),
                "prefix-only" => c.body = r#"{"hc_":1,"alert_":2}"#.into(),
                "empty-key" => c.body = r#"{"":1}"#.into(),
                "similar-prefix" => c.body = r#"{"hcx_plat5":1}"#.into(),
                "folded-key-not-allowed" => c.body = r#"{"Alert_plat5":1}"#.into(),
                "bad-json" => c.body = "{\"hc_a\":".into(),
                "empty-body" => c.body = String::new(),
                "array-body" => c.body = "[1]".into(),
                "string-body" => c.body = "\"x\"".into(),
                "number-body" => c.body = "5".into(),
                "huge-number" => c.body = r#"{"hc_plat5_h":1e999}"#.into(),
                "nul-key" => c.body = r#"{"hc_plat5_\u0000k":1}"#.into(),
                "nul-value" => c.body = r#"{"hc_plat5_nv":"a\u0000b"}"#.into(),
                "trailing-data" => c.body = r#"{"hc_plat5_t":1} {"x":2}"#.into(),
                "trailing-junk" => c.body = r#"{"hc_plat5_j":1} junk"#.into(),
                "atomic-failure" => c.body = r#"{"hc_plat5_first":1,"hc_plat5_second":"a\u0000b"}"#.into(),
                "large-value" => c.body = format!("{{\"hc_plat5_large\":\"{}\"}}", "x".repeat(200_000)),
                _ => return None,
            }
        }
        _ => return None,
    }

    if action == "alerts-config-set" && label == "atomic-failure" {
        c.body = r#"{"hc_plat5_first":1,"hc_plat5_second":2}"#.into();
        c.seed.push("CREATE FUNCTION test_reject_last() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.key='hc_plat5_second' THEN RAISE EXCEPTION 'deliberate fixture failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_last BEFORE INSERT ON system_config FOR EACH ROW EXECUTE FUNCTION test_reject_last()".into());
        c.cleanup.insert(0,"DROP TRIGGER IF EXISTS reject_last ON system_config; DROP FUNCTION IF EXISTS test_reject_last()".into());
    }
    Some(c)
}

impl RequestCheck<'_> {
    async fn streaks(&self) -> Result<(), BoxError> {
        let mut streaks = vec![];
        for row in self.window.db.query("SELECT check_name,to_jsonb(max(checked_at))::text FROM health_history WHERE check_name LIKE 'plat5-%' GROUP BY check_name ORDER BY max(checked_at) DESC",&[]).await?{
     let name:String=row.get(0);
     let (count,error,sent)=match name.as_str(){
       "plat5-disk"=>(4,Some("disk <full> & \u{2028}"),Some("2026-10-01T10:30:00Z")),
       "plat5-acked"=>(3,Some("a3"),Some("2026-10-01T11:00:00Z")),
       "plat5-empty"|"plat5-null"=>(3,None,None),
       "plat5-long"=>(3,Some("z"),None),
       "plat5-mail"|"plat5-dns"|"plat5-warn"=>continue,
       _=>return Err("unexpected health check fixture".into()),
     };
     let last:String=serde_json::from_str(&row.get::<_,String>(1))?;
     let mut v=json!({"checkName":name,"consecutive":count,"suppressed":name=="plat5-acked","lastChecked":last.replace("+00:00","Z")});
     if let Some(detail)=error{v["lastError"]=json!(detail);}
     if let Some(ts)=sent{v["alertSentAt"]=json!(ts);}
     streaks.push(v);
   }
        let count = match self.label {
            "empty" => 0,
            "minio-streak" => 5,
            _ => 4,
        };
        if streaks.len() != count {
            return Err("wrong number of health fixtures".into());
        }
        self.reply.expect(200, &json!(streaks))
    }
    pub(super) async fn alerts(&self, state: &mut Value, e: &mut Effects) -> Result<(), BoxError> {
        let (action, label) = (self.action, self.label);
        let rows = state.as_array_mut().ok_or("no health table")?;
        if action == "alerts-list" || action == "alerts-config-get" {
            if label == "scoped" {
                e.denied(
                    self.path,
                    &format!(
                        "audit.read (domain-scoped principal; org-wide-only surface, domain={})",
                        self.actor.b_domain
                    ),
                );
                return self.fail(403, "Forbidden");
            }
            if action == "alerts-list" {
                return self.streaks().await;
            }
            if label == "read-failure" {
                return self.fail(500, "database error");
            }
            let mut config = json!({});
            for row in rows {
                if let Some(key) = row["key"]
                    .as_str()
                    .filter(|v| v.starts_with("hc_") || v.starts_with("alert_"))
                {
                    config[key] = row["value"].clone();
                }
            }
            return self.reply.expect(200, &config);
        }
        match label {
            "folded" | "unknown-key" | "duplicate-key" | "trailing-data" | "trailing-junk"
            | "null-then-value" | "value-then-null" | "bad-json" | "empty-body" | "null-body"
            | "array-body" | "string-body" | "number-body" | "number-name" | "null-name"
            | "huge-number" | "nul-name" | "nul-key" | "nul-value" => {
                return self.fail(400, "invalid JSON")
            }
            "missing" | "empty-name" => return self.fail(400, "checkName required"),
            "atomic-failure" => return self.fail(500, "database error"),
            _ => {}
        }
        let latest = self.after.as_array().ok_or("no current health state")?;
        if action == "alerts-config-set" {
            let fields: BTreeMap<String, Box<serde_json::value::RawValue>> =
                serde_json::from_str(&self.case.body)?;
            if let Some(k) = fields
                .keys()
                .find(|k| !k.starts_with("hc_") && !k.starts_with("alert_"))
            {
                return self.fail(400, &format!("config key not writable via alerts API: {k}"));
            }
            self.reply.empty(204)?;
            e.commands.push("alert_config_set");
            for (key, raw) in fields {
                let value: String = self
                    .window
                    .db
                    .query_one("SELECT $1::text::jsonb::text", &[&raw.get()])
                    .await?
                    .get(0);
                let saved = latest
                    .iter()
                    .find(|r| r["key"] == key)
                    .ok_or("missing config value")?;
                let now = self.window.timestamp(&saved["updated_at"]).await?;
                if let Some(row) = rows.iter_mut().find(|r| r["key"] == key) {
                    row["value"] = json!(value);
                    row["updated_at"] = now;
                } else {
                    rows.push(json!({"key":key,"value":value,"description":"Health check configuration","encrypted":false,"updated_by":null,"updated_at":now}));
                }
            }
        } else {
            let name = serde_json::from_str::<Value>(&self.case.body)?["checkName"].take();
            let ack = action == "alerts-ack";
            self.reply.empty(204)?;
            e.commands
                .push(if ack { "alert_ack" } else { "alert_unsuppress" });
            if let Some(row) = rows.iter_mut().find(|r| r["check_name"] == name) {
                let saved = latest
                    .iter()
                    .find(|r| r["check_name"] == name)
                    .ok_or("missing health check")?;
                row["suppressed"] = json!(ack);
                row["updated_at"] = self.window.timestamp(&saved["updated_at"]).await?;
                if ack {
                    row["acknowledged_at"] = row["updated_at"].clone();
                }
            } else if ack {
                let saved = latest
                    .iter()
                    .find(|r| r["check_name"] == name)
                    .ok_or("missing acknowledgement")?;
                let ts = self.window.timestamp(&saved["updated_at"]).await?;
                rows.push(json!({"check_name":name,"created_at":ts,"updated_at":ts,"suppressed":true,"acknowledged_at":ts,"alert_sent_at":null}));
            }
        }
        rows.sort_by_key(|r| {
            (
                r["key"].is_string(),
                r["check_name"]
                    .as_str()
                    .or_else(|| r["key"].as_str())
                    .map(str::to_owned),
            )
        });
        Ok(())
    }
}
