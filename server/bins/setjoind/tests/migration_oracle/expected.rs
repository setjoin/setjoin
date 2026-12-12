//! Assertions derived from seeded jobs and the public source-profile schemas.
use super::{
    plan::{self, Fx, Plan},
    REQUEST_ID,
};
use crate::calendar_mail_checks::{denied, row, Reply, Window};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check;

pub(super) struct Call<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub fx: &'a Fx,
    pub p: &'a Plan,
    pub attempt: usize,
}

#[derive(Default)]
pub(super) struct Changes {
    pub audit: Vec<Value>,
    pub notifications: Vec<Value>,
    pub receipt: Option<&'static str>,
}

fn problem(reply: &Reply, status: u16, detail: &str) -> Result<(), BoxError> {
    reply.json(REQUEST_ID, status, &check::problem(status, "", detail), &[])
}

impl Call<'_> {
    pub(super) fn verify(
        &self,
        reply: &Reply,
        expected: &mut Value,
        actual: &Value,
        window: &Window,
    ) -> Result<Changes, BoxError> {
        let mut changes = Changes::default();
        if matches!(self.label, "foreign" | "wrong-perm" | "denied") {
            let reason = match self.label {
                "foreign" => format!(
                    "org-wide-only surface (domain-scoped principal; domain={})",
                    self.fx.a.domain
                ),
                _ if plan::is_read(self.action) => {
                    "domains.read|queue.read|reports.read|mail.pipeline|mail.security".to_owned()
                }
                _ => "mail.pipeline".to_owned(),
            };
            problem(reply, 403, "Forbidden")?;
            changes.audit.push(denied(&self.p.path, &reason));
            changes.receipt = Some("console.denied");
            return Ok(changes);
        }
        match self.action {
            "jobs" | "job-get" => self.jobs(reply, &expected["jobs"])?,
            "job-delete" if self.label == "invalid" => problem(reply, 400, "invalid job id")?,
            "job-delete" => {
                changes.receipt = Some("migration.job.delete");
                if self.label == "missing" || self.attempt != 0 {
                    problem(reply, 404, "job not found")?;
                } else {
                    reply.api(REQUEST_ID, 204, None, &[])?;
                    let id = if self.label == "other" {
                        self.fx.j2
                    } else {
                        self.fx.j1
                    };
                    row(&expected["jobs"], "id", &json!(id))?;
                    expected["jobs"]
                        .as_array_mut()
                        .ok_or("jobs")?
                        .retain(|r| r["id"] != id);
                }
            }
            "source-get" => self.source(reply)?,
            "source-delete" if self.label == "invalid" => {
                problem(reply, 404, "unknown source type")?
            }
            "source-delete" => {
                changes.receipt = Some("migration.source.delete");
                reply.api(REQUEST_ID, 204, None, &[])?;
                let key = match self.label {
                    "ews" | "missing" => "ews.global",
                    "m365" => "m365.app",
                    _ => "imap.defaults",
                };
                let old = expected["config"]
                    .as_object_mut()
                    .ok_or("profiles")?
                    .remove(key);
                if let Some(old) = old {
                    changes
                        .notifications
                        .push(json!({"operation":"delete","key":key,"encrypted":old["encrypted"]}));
                } else if self.label != "missing" && self.attempt == 0 {
                    return Err("profile fixture missing".into());
                }
            }
            "put-imap" | "put-ews" | "put-m365" => {
                if let Some(detail) = validation_error(self.action, self.label) {
                    problem(reply, 400, &detail)?;
                } else {
                    reply.api(REQUEST_ID, 204, None, &[])?;
                    changes.receipt = Some("migration.source.save");
                    changes.notifications.push(self.save(
                        &mut expected["config"],
                        &actual["config"],
                        window,
                    )?);
                }
            }
            "m365-connect" => {
                if let Some((status, message)) = connect_error(self.label) {
                    reply.api(REQUEST_ID, status, Some("text/plain; charset=utf-8"), &[])?;
                    if reply.body.as_ref() != format!("{message}\n").as_bytes() {
                        return Err("wrong consent failure".into());
                    }
                } else {
                    changes.receipt = Some("migration.m365.consent");
                    self.redirect(reply, &mut expected["consent"], &actual["consent"], window)?;
                }
            }
            _ => return Err("unknown migration operation".into()),
        }
        Ok(changes)
    }

    fn jobs(&self, reply: &Reply, jobs: &Value) -> Result<(), BoxError> {
        let (a, b, c) = (self.fx.j1, self.fx.j2, self.fx.j3);
        let entry = |id: i64| -> Result<Value, BoxError> {
            let seed = row(jobs, "id", &json!(id))?;
            let mut out = json!({});
            for field in [
                "id",
                "user_id",
                "source_type",
                "status",
                "conflict_strategy",
                "progress",
                "error_log",
            ] {
                out[field] = seed[field].clone();
            }
            for field in ["started_at", "completed_at", "created_at"] {
                out[field] = if let Some(text) = seed[field].as_str() {
                    let ts: jiff::Timestamp = text.parse()?;
                    json!(format!("{ts:.0}"))
                } else {
                    Value::Null
                };
            }
            Ok(out)
        };
        let body = if self.action == "jobs" {
            let selected = match self.label {
                "invalid" | "spaced" => return problem(reply, 400, "invalid user_id"),
                "status" => vec![b],
                "user" => vec![c, b],
                "both" => vec![c],
                "plus" => vec![a],
                "empty" => vec![],
                "success" | "head" => vec![c, b, a],
                _ => return Err("unknown list filter".into()),
            };
            Value::Array(
                selected
                    .into_iter()
                    .map(entry)
                    .collect::<Result<Vec<_>, _>>()?,
            )
        } else {
            match self.label {
                "invalid" | "huge" => return problem(reply, 400, "invalid job id"),
                "missing" | "negative" | "zero" => return problem(reply, 404, "job not found"),
                "failed" => entry(b)?,
                "cancelled" => entry(c)?,
                "success" | "head" | "plus" => entry(a)?,
                _ => return Err("unknown job case".into()),
            }
        };
        // The failed fixture stores n as a PostgreSQL numeric of scale two.
        // Its compact JSON retains both decimals, including in HEAD length.
        let wire = format!("{body}\n").replace("\"n\":1.5,", "\"n\":1.50,");
        reply.json_stream(REQUEST_ID, 200, &wire, self.p.head, false)
    }

    fn source(&self, reply: &Reply) -> Result<(), BoxError> {
        let profile = match self.label {
            "invalid" => return problem(reply, 404, "unknown source type"),
            "ews-wrapper" | "ews-array" => return problem(reply, 500, "invalid encrypted config"),
            "ews-base64" => return problem(reply, 500, "invalid encrypted data"),
            "ews-plain" | "ews-garbage" | "ews-null" | "ews-fields" | "m365-fields"
            | "imap-sealed" | "imap-missing" | "ews-missing" | "m365-missing" => {
                return problem(reply, 404, "config not found")
            }
            "success" => serde_json::from_str(plan::IMAP_ROW)?,
            "ews" => {
                let mut profile: Value = serde_json::from_str(plan::EWS_PLAIN)?;
                profile["password"] = json!("");
                profile
            }
            "m365" => {
                let mut profile: Value = serde_json::from_str(plan::M365_PLAIN)?;
                profile["client_secret"] = json!("");
                profile
            }
            "m365-folded" => {
                json!({"client_id":"","client_secret":"","tenant_id":"","cloud":"","source_email":""})
            }
            _ => return Err("unknown profile fixture".into()),
        };
        reply.json(REQUEST_ID, 200, &profile, &[])
    }

    fn save(
        &self,
        expected: &mut Value,
        after: &Value,
        window: &Window,
    ) -> Result<Value, BoxError> {
        let mut profile: Value = serde_json::from_str(&self.p.body)?;
        let key = match self.action {
            "put-imap" => {
                if profile["port"].is_null() {
                    profile["port"] = json!(993);
                }
                if profile["tls_mode"].is_null() || self.label == "ssl" {
                    profile["tls_mode"] = json!("tls");
                }
                if self.label == "policy-empty" {
                    let obj = profile.as_object_mut().ok_or("profile")?;
                    obj.remove("private_hosts");
                    obj.remove("private_cidrs");
                }
                "imap.defaults"
            }
            "put-ews" => {
                for (name, default) in [
                    ("authMode", json!("per_user")),
                    ("insecureSkipVerify", json!(false)),
                    ("password", json!("")),
                ] {
                    if profile[name].is_null() {
                        profile[name] = default;
                    }
                }
                "ews.global"
            }
            "put-m365" => {
                for name in ["tenant_id", "cloud", "source_email"] {
                    if profile[name].is_null() {
                        profile[name] = json!("");
                    }
                }
                "m365.app"
            }
            _ => return Err("unknown source type".into()),
        };
        let exists = expected.get(key).is_some();
        let sealed = key != "imap.defaults";
        // The plaintext upsert updates only value and timestamp on conflict.
        let encrypted = sealed || expected[key]["encrypted"] == true;
        let stored = if sealed {
            let raw = &after[key]["value"];
            let enc = raw["_enc"].as_str().ok_or("missing sealed profile")?;
            if raw == &expected[key]["value"] {
                return Err("profile was not re-sealed".into());
            }
            let setjoin_mailboxes::migration::Unsealed::Plain(opened) =
                setjoin_mailboxes::migration::unseal(&raw.to_string(), &plan::root())
            else {
                return Err("invalid sealed profile".into());
            };
            check::same("stored source profile", &profile, &opened)?;
            json!({"_enc":enc})
        } else {
            profile
        };
        expected[key] = json!({"key":key,"value":stored,"description":null,"encrypted":encrypted,
            "updated_at":window.stamp(&after[key]["updated_at"])?,"updated_by":null});
        let op = if exists { "update" } else { "insert" };
        Ok(json!({"operation":op,"key":key,"encrypted":encrypted}))
    }

    fn redirect(
        &self,
        reply: &Reply,
        expected: &mut Value,
        after: &Value,
        window: &Window,
    ) -> Result<(), BoxError> {
        let cloud = if self.label == "china" {
            "china"
        } else {
            "global"
        };
        let login = if cloud == "china" {
            "login.chinacloudapi.cn"
        } else {
            "login.microsoftonline.com"
        };
        let client = if self.label == "escape-client-id" {
            "id+with%26space%3C%C3%A9"
        } else {
            "app-123"
        };
        let new = row(after, "actor_user_id", &json!(self.fx.a.user))?;
        let state = new["state_token"]
            .as_str()
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .ok_or("invalid consent state")?;
        let issued = window.stamp(&new["issued_at"])?;
        let expires = Window(
            window.0 + std::time::Duration::from_secs(600),
            window.1 + std::time::Duration::from_secs(600),
        )
        .stamp(&new["expires_at"])?;
        let consent = expected.as_array_mut().ok_or("consent list")?;
        let id = new["id"]
            .as_i64()
            .filter(|n| *n > 0 && consent.iter().all(|r| r["id"] != *n))
            .ok_or("invalid consent row id")?;
        // The reducer only prunes the requesting actor's spent and expired rows.
        if self.label == "stale" {
            consent.retain(|r| r["actor_user_id"] != self.fx.a.user);
        }
        consent.push(json!({"id":id,"actor_user_id":self.fx.a.user,"state_token":state,"cloud":cloud,"issued_at":issued,"expires_at":expires,"consumed_at":null}));
        let url=format!("https://{login}/organizations/adminconsent?client_id={client}&redirect_uri=https%3A%2F%2Fmail.test%2Fadmin%2Fmigration%2Fm365%2Fcallback&state={state}");
        let cookie=format!("m365_oauth_state={state}; Path=/admin/migration/m365; Max-Age=600; HttpOnly; SameSite=Lax");
        let extra = [("location", url.as_str()), ("set-cookie", cookie.as_str())];
        let html = "text/html; charset=utf-8";
        if self.p.head {
            // The redirect handler writes the anchor only on a GET.
            if reply.status != 302 {
                return Err("expected HEAD redirect".into());
            }
            check::api_headers(&reply.headers, REQUEST_ID, &extra)?;
            check::header(&reply.headers, "content-type", Some(html))?;
            check::header(&reply.headers, "content-length", None)?;
        } else {
            reply.api(REQUEST_ID, 302, Some(html), &extra)?;
        }
        let body = if self.p.head {
            String::new()
        } else {
            format!("<a href=\"{}\">Found</a>.\n\n", url.replace('&', "&amp;"))
        };
        if reply.body.as_ref() != body.as_bytes() {
            return Err("consent redirect HTML differs".into());
        }
        Ok(())
    }
}

fn connect_error(label: &str) -> Option<(u16, &'static str)> {
    match label {
        "invalid" => Some((400, "unknown cloud")),
        "no-config" | "plain" => Some((
            400,
            "M365 config not found \u{2014} save client ID and secret first",
        )),
        "bad-wrapper" => Some((500, "failed to parse M365 config")),
        "bad-base64" | "bad-cipher" | "bad-fields" => Some((500, "failed to read M365 config")),
        _ => None,
    }
}

fn validation_error(action: &str, label: &str) -> Option<String> {
    let msg=match (action,label) {
        (_,"case-keys"|"unknown-keys"|"null-fields"|"bad-json"|"empty-body"|"array"|"null-body"|"typed"|"typed-bool"|"float-port"|"trailing")=>"invalid JSON body",
        ("put-imap","invalid"|"no-host")=>"host is required",
        ("put-imap","bad-tls")=>r#"unsupported tls_mode "ssl3\"" (must be tls, starttls, or none)"#,
        ("put-ews","invalid"|"no-url")=>"serverURL is required",
        ("put-ews","no-user")=>"username is required",
        ("put-ews","http"|"no-scheme"|"bad-port"|"space-host"|"escaped-host"|"bad-escape"|"control"|"empty-host")=>"invalid serverURL: EWS server URL must use https scheme",
        ("put-ews","ip"|"loopback"|"ipv6"|"local"|"userinfo")=>"invalid serverURL: URL is not allowed (must be http/https to a public host)",
        ("put-m365","invalid"|"no-client")=>"client_id is required",
        ("put-m365","no-secret")=>"client_secret is required",
        (_,"policy-half"|"policy-cidr-half")=>"invalid private-network policy: private-policy hosts and CIDRs must be configured together",
        (_,"policy-bad-host"|"policy-slash-host"|"policy-null-element")=>{
            let host=match label {"policy-bad-host"=>"10.0.0.1","policy-slash-host"=>"a/b",_=>""};
            return Some(format!("invalid private-network policy: invalid private-policy hostname \"{host}\""));
        }
        (_,"policy-bad-cidr"|"policy-wide-cidr"|"policy-public-cidr")=>{
            let cidr=match label {"policy-wide-cidr"=>"10.0.0.0/7","policy-public-cidr"=>"8.8.8.0/24",_ if action=="put-ews"=>"1.2.3.4/33",_=>"nonsense"};
            return Some(format!("invalid private-network policy: invalid private-policy CIDR \"{cidr}\""));
        }
        _=>return None,
    };
    Some(msg.to_owned())
}
