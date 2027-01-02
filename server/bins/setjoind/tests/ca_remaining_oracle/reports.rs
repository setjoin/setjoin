//! Assemble reports from the seeded principals and independent database values.
use super::*;
use std::str::FromStr;
use tokio_postgres::Client;
pub struct Fixture<'a> {
    pub a: i64,
    pub b: i64,
    pub t: i64,
    pub admin: &'a str,
    pub other: &'a str,
    pub target: &'a str,
}
fn utc(v: &Value) -> Result<Value, BoxError> {
    Ok(json!(jiff::Timestamp::from_str(
        v.as_str().ok_or("time column")?
    )?
    .to_string()))
}
fn fields(row: &Value, names: &[&str]) -> Result<Value, BoxError> {
    let mut v = json!({});
    for k in names {
        v[*k] = row
            .get(*k)
            .ok_or_else(|| format!("missing column {k}"))?
            .clone();
    }
    Ok(v)
}

async fn history(db: &Client, ids: &[i64]) -> Result<Value, BoxError> {
    let mut rows = vec![];
    for id in ids {
        let raw:String=db.query_one("SELECT (to_jsonb(l)||jsonb_build_object('source_ip',host(source_ip)))::text FROM ca_signin_log l WHERE id=$1",&[id]).await?.try_get(0)?;
        let mut row = fields(
            &serde_json::from_str(&raw)?,
            &[
                "id",
                "occurred_at",
                "user_id",
                "source_ip",
                "protocol",
                "client_type",
                "device_fp",
                "country",
                "matched_policy_id",
                "decision",
                "would_decision",
                "report_only",
                "correlation_id",
                "evaluated",
            ],
        )?;
        row["occurred_at"] = utc(&row["occurred_at"])?;
        rows.push(row);
    }
    Ok(json!(rows))
}

impl Fixture<'_> {
    fn principals(&self) -> [Value; 2] {
        [
            json!({"id":self.a,"email":self.admin,"display_name":"ca2-admin"}),
            json!({"id":self.t,"email":self.target,"display_name":"ca2-target"}),
        ]
    }
    pub fn admins(&self, action: &str, label: &str) -> Value {
        let [a, t] = self.principals();
        let admins = match (action, label) {
            ("bg-get", "empty") | ("gate", "lockdown-no-exclude") => vec![],
            ("gate", l) if !l.ends_with("-break-glass") => vec![t],
            _ => vec![a, t],
        };
        json!({"admins":admins})
    }
    pub async fn read(
        &self,
        db: &Client,
        action: &str,
        label: &str,
        before: &Value,
    ) -> Result<Value, BoxError> {
        Ok(match action {
            "loc-list" | "str-list" => {
                let locations = action == "loc-list";
                let table = if locations {
                    "named_locations"
                } else {
                    "auth_strengths"
                };
                let mut list = vec![];
                for row in before[table].as_array().ok_or("report rows")? {
                    if locations && !row["deleted_at"].is_null() && label != "deleted" {
                        continue;
                    }
                    let mut item = if locations {
                        fields(
                            row,
                            &[
                                "id",
                                "name",
                                "description",
                                "ip_ranges",
                                "countries",
                                "is_trusted",
                                "deleted_at",
                                "created_at",
                                "updated_at",
                            ],
                        )?
                    } else {
                        fields(
                            row,
                            &[
                                "id",
                                "slug",
                                "name",
                                "description",
                                "requirement",
                                "min_acr",
                                "builtin",
                                "created_at",
                                "updated_at",
                            ],
                        )?
                    };
                    for key in ["created_at", "updated_at", "deleted_at"] {
                        if !item[key].is_null() {
                            item[key] = utc(&item[key])?;
                        }
                    }
                    list.push(item);
                }
                list.sort_by_key(|r| {
                    (
                        r["builtin"] == false,
                        r["name"].as_str().unwrap_or_default().to_owned(),
                        r["id"].as_i64(),
                    )
                });
                json!(list)
            }
            "bg-get" | "gate" => self.admins(action, label),
            "principals" => {
                let [a, t] = self.principals();
                let users = match label {
                    "invalid" => vec![a],
                    "groups" => vec![],
                    _ => vec![a, t],
                };
                json!({"users":users,"groups":[]})
            }
            "signin" => {
                let ids: &[i64] = match label {
                    "limit" => &[941105],
                    "corr" => &[941101],
                    _ => &[941105, 941101, 941103, 941104],
                };
                json!({"rows":history(db,ids).await?})
            }
            "why" => {
                json!({"found":true,"user_id":self.a,"rows":history(db,&[941105,941101,941103]).await?})
            }
            "sessions-log" => {
                let mut records = vec![];
                if label != "foreign" {
                    records.push(json!({"id":941201,"user_id":self.t,"scope":"all","reason":"admin_revoke_all","created_by":self.a,"created_at":"2026-10-01 12:00:00+00"}));
                }
                records.push(json!({"id":941202,"user_id":self.b,"scope":"jti","reason":"logout","created_by":null,"created_at":"2026-10-01 12:00:00+00"}));
                json!(records)
            }
            "risk-list" => {
                let mut records = vec![];
                for (id, email) in [(self.t, self.target), (self.b, self.other)] {
                    if (label == "limit" && id != self.t) || (label == "foreign" && id != self.b) {
                        continue;
                    }
                    let r = before["user_risk"]
                        .as_array()
                        .ok_or("risk list")?
                        .iter()
                        .find(|r| r["user_id"] == id)
                        .ok_or("missing risk")?;
                    records.push(json!({"user_id":id,"email":email,"score":r["score"],"level":r["level"],"signals":r["signals"],"updated_at":"2026-10-01 12:00:00.25+00"}));
                }
                json!(records)
            }
            "tpl-list" => {
                let mut list = vec![];
                for row in rows(db,"SELECT (to_jsonb(t)||jsonb_build_object('created_at',created_at::text))::text FROM ca_templates t ORDER BY suggested_priority").await?{
        list.push(fields(&row,&["id","slug","name","description","scope_type","scope_target","conditions","actions","suggested_priority","created_at"])?);
     }
                json!(list)
            }
            "impact" if label == "list" => {
                json!({"shown":2,"total":2,"users":[{"id":self.a,"address":self.admin,"is_admin":true},{"id":self.t,"address":self.target,"is_admin":false}],"admin_users":[{"id":self.a,"address":self.admin}]})
            }
            "impact" => {
                let scaled = i32::from(label != "missing");
                json!({"window":"7d","window_has_data":scaled!=0,"matched":3*scaled,"would_block":2*scaled,"would_step_up":scaled,"would_notify":0,"distinct_users":2*scaled,"would_block_admins":scaled})
            }
            "simulate" => {
                let excluded = matches!(label, "from-signin" | "signin-grants");
                let mut beta = json!({"policy_id":POL_B,"name":"ca2-beta","priority":9702,"scope":"user","outcome":"excluded"});
                let mut delta = json!({"policy_id":POL_D,"name":"ca2-delta","priority":9704,"scope":"global","outcome":"excluded"});
                if excluded {
                    json!({"matched_policy":null,"decision":"applied","evaluated":[beta,delta]})
                } else {
                    if label == "signin-override" {
                        beta["outcome"] = json!("would_block");
                    } else {
                        beta["outcome"] = json!("skipped");
                        beta["first_failed"] = json!("scope:user");
                    }
                    delta["outcome"] = json!("applied");
                    json!({"matched_policy":POL_D,"decision":"allow","grants":[{"type":"allow"}],"evaluated":[beta,delta]})
                }
            }
            "coverage" => {
                let gaps=[("scope","group","warning"),("client_type","mobile","warning"),("scope","role","warning"),("client_type","web","warning"),("client_type","imap","danger"),("client_type","smtp","danger")].map(|(kind,detail,severity)|json!({"kind":kind,"detail":detail,"severity":severity}));
                json!({"gaps":gaps,"shadowed":[]})
            }
            "doctor" => {
                let checks = json!([{"name":"feature_on","passed":false,"next_action":"Enable feature.conditional_access in feature toggles"},{"name":"break_glass_configured","passed":true},{"name":"has_report_only_policy","passed":true},{"name":"no_coverage_gaps","passed":false,"next_action":"Run `mailctl ca coverage` to see gaps; create policies to cover flagged protocols"}]);
                json!({"score":2,"total":4,"checks":checks,"hygiene":{"stale_report_only":[{"id":POL_B,"name":"ca2-beta","state":"report_only","days_since_created":40}]},"time_to_first_policy_sec":if label=="ttfp"{Some(307)}else{None}})
            }
            "export" => export(before)?,
            "diff" => {
                if label == "names-only" {
                    json!({"added":[],"removed":[],"changed":[{"name":"ca2-alpha"},{"name":"ca2-beta"},{"name":"ca2-delta"}]})
                } else {
                    json!({"added":[{"name":"ca2-added"}],"removed":[],"changed":[{"name":"ca2-beta"}]})
                }
            }
            _ => return Err(format!("unhandled read {action}").into()),
        })
    }
}

fn export(before: &Value) -> Result<Value, BoxError> {
    let mut policies = vec![];
    for policy in before["conditional_access_policies"]
        .as_array()
        .ok_or("policies")?
    {
        let mut doc = fields(
            policy,
            &["name", "priority", "scope_type", "conditions", "actions"],
        )?;
        for k in ["description", "scope_target"] {
            if policy[k] != "" {
                doc[k] = policy[k].clone();
            }
        }
        policies.push(doc);
    }
    let mut locations = vec![];
    for loc in before["named_locations"].as_array().ok_or("locations")? {
        if !loc["deleted_at"].is_null() {
            continue;
        }
        let mut doc = fields(loc, &["id", "name", "countries"])?;
        doc["cidrs"] = loc["ip_ranges"].clone();
        doc["trusted"] = loc["is_trusted"].clone();
        locations.push(doc);
    }
    let mut strengths = vec![];
    for strength in before["auth_strengths"].as_array().ok_or("strengths")? {
        let mut doc = fields(strength, &["id", "slug", "name", "builtin", "min_acr"])?;
        doc["combinations"] = strength["requirement"].clone();
        strengths.push(doc);
    }
    Ok(
        json!({"schemaVersion":1,"generatedBy":"setjoin","policies":policies,"named_locations":locations,"auth_strengths":strengths}),
    )
}
