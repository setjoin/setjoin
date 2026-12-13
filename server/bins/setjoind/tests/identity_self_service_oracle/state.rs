use super::*;
use std::time::SystemTime;
use tokio_postgres::Client;

type Rows = Vec<Value>;
fn rows<'a>(data: &'a mut Value, key: &str) -> Result<&'a mut Rows, BoxError> {
    Ok(data[key].as_array_mut().ok_or("expected row list")?)
}
fn remove(data: &mut Value, key: &str, id: i64) -> Result<(), BoxError> {
    let r = rows(data, key)?;
    let size = r.len();
    r.retain(|row| row["id"] != id);
    if r.len() + 1 != size {
        return Err(format!("missing {key} fixture").into());
    }
    Ok(())
}
fn find<'a>(data: &'a Value, key: &str, id: i64) -> Result<&'a Value, BoxError> {
    Ok(data[key]
        .as_array()
        .ok_or("expected row list")?
        .iter()
        .find(|r| r["id"] == id)
        .ok_or("missing persisted row")?)
}
fn put(data: &mut Value, key: &str, item: Value) -> Result<(), BoxError> {
    let r = rows(data, key)?;
    if let Some(row) = r.iter_mut().find(|v| v["id"] == item["id"]) {
        *row = item;
    } else {
        r.push(item);
    }
    Ok(())
}

pub(super) async fn check_receipt(
    c: &Client,
    prior: &[String],
    action: &str,
    changed: bool,
) -> Result<(), BoxError> {
    let name = match action {
        "app-create" => Some("app.create"),
        "app-revoke" => Some("app.revoke"),
        "hook-create" => Some("webhook.create"),
        "hook-delete" => Some("webhook.delete"),
        "cert-upload" => Some("cert.store"),
        "cert-default" => Some("cert.default"),
        "cert-delete" => Some("cert.delete"),
        "recipient-upload" => Some("recipient.store"),
        "recipient-delete" => Some("recipient.delete"),
        "receipt" => Some("read-receipt"),
        "migration-start" => Some("migration.start"),
        "migration-delete" => Some("migration.delete"),
        _ => None,
    };
    let wanted: Vec<_> = name
        .filter(|_| changed)
        .map(|kind| format!("self-service.{kind}"))
        .into_iter()
        .collect();
    let actual:Vec<_>=c.query("SELECT command FROM rust_operation_receipts WHERE family='F21' AND operation_id::text<>ALL($1::text[]) ORDER BY command",&[&prior]).await?.into_iter().map(|r|r.get::<_,String>(0)).collect();
    check::same("identity command receipts", &json!(wanted), &json!(actual))?;
    Ok(())
}

pub(super) struct Case<'a> {
    pub c: &'a Client,
    pub a: &'a fixture::Account,
    pub b: &'a fixture::Account,
    pub ids: &'a [(i64, &'static str)],
    pub emails: &'a [String; 2],
    pub action: &'a str,
    pub label: &'a str,
    pub started: SystemTime,
    pub window: &'a admin::Window<'a>,
    pub before: &'a mut Value,
    pub after: &'a Value,
}
impl Case<'_> {
    fn id(&self, name: &str) -> Result<i64, BoxError> {
        self.ids
            .iter()
            .find(|(_, n)| *n == name)
            .map(|(n, _)| *n)
            .ok_or_else(|| format!("missing {name}").into())
    }
    async fn add_app(&mut self, response: Option<&Value>) -> Result<Value, BoxError> {
        let name = if self.label == "control-escapes" {
            "Desk\u{8}\u{c} literal\\b"
        } else {
            "Desktop <&>"
        };
        let secret = response
            .map(|v| v["token"].as_str().ok_or("one-time token"))
            .transpose()?;
        if secret.is_some_and(|v| {
            v.len() != 72
                || !v.starts_with("mail-ap-")
                || !v.as_bytes()[8..]
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        }) {
            return Err("invalid token encoding".into());
        }
        let hash = secret.map(|t| format!("{:x}", Sha256::digest(t.as_bytes())));
        let row=self.c.query_one("SELECT id,token_hash FROM app_passwords WHERE user_id=$1 AND name=$2 AND created_at BETWEEN $3 AND clock_timestamp() AND ($4::text IS NULL OR token_hash=$4)",&[&self.a.user,&name,&self.started,&hash]).await?;
        let actual: String = row.get(1);
        if actual.len() != 64 || !actual.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("failed token digest check".into());
        }
        let id: i64 = row.get(0);
        rows(self.before,"app_passwords")?.push(json!({"id":id,"user_id":self.a.user,"name":name,"label":"desk","token_hash":actual,"expires":false,"last_used":false,"revoked":false}));
        Ok(json!({"name":name,"token":secret}))
    }
    async fn certificate(&mut self) -> Result<Value, BoxError> {
        let (label, filename, first, last) = (
            match self.label {
                "query-label" => "Query <&>",
                "default-label" => "default",
                _ => "Desk <&>",
            },
            if self.label == "expired" {
                "expired.pem"
            } else {
                "recipient.pem"
            },
            if self.label == "expired" {
                "2020-10-01"
            } else {
                "2026-10-01"
            },
            if self.label == "expired" {
                "2021-10-01"
            } else {
                "2095-10-01"
            },
        );
        let mut pem = std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/conformance/identity-self-service/fixtures")
                .join(filename),
        )?;
        if self.label == "mislabeled" {
            pem = pem.replace("CERTIFICATE", "OTHER BLOCK");
        }
        let (table, actor, column) = if self.action == "cert-upload" {
            ("user_smime_certs", "user_id", "created_at")
        } else {
            ("recipient_smime_certs", "owner_user_id", "first_seen")
        };
        let old = rows(self.before, table)?
            .iter()
            .find(|r| r[actor] == self.a.user && (actor == "owner_user_id" || r["label"] == label));
        let stamp = old.map(|r| r[column].clone());
        let old_id = old.map(|r| r["id"].clone());
        let old_envelope = old.map(|r| r["private_key_enc"].clone());
        let prior = if let Some(v) = &stamp {
            Some(
                self.c
                    .query_one(
                        "SELECT $1::text::timestamptz",
                        &[&v.as_str().ok_or("prior timestamp")?],
                    )
                    .await?
                    .get::<_, SystemTime>(0),
            )
        } else {
            None
        };
        if self.action == "cert-upload" {
            let stored = validate_key(self.c, self.a, self.started, self.label, prior).await?;
            if old_envelope.is_some_and(|v| v == stored.envelope)
                || old_id.is_some_and(|v| v != stored.id)
            {
                return Err("certificate replacement did not refresh the envelope in place".into());
            }
            let r = find(self.after, table, stored.id)?;
            let created = match stamp {
                Some(v) => v,
                None => self.window.timestamp(&r["created_at"]).await?,
            };
            put(
                self.before,
                table,
                json!({"id":stored.id,"user_id":self.a.user,"label":label,"cert_pem":pem,"issued_at":format!("{first}T00:00:00+00:00"),"expires_at":format!("{last}T00:00:00+00:00"),"is_default":self.label!="second-cert","created_at":created,"private_key_enc":stored.envelope}),
            )?;
            Ok(json!({"label":label,"status":"stored"}))
        } else {
            let id = validate_recipient(self.c, self.a, self.started, self.label, prior).await?;
            if old_id.is_some_and(|v| v != id) {
                return Err("recipient upsert changed identity".into());
            }
            let label = if self.label == "replace-blank" {
                "recipient-a"
            } else {
                label
            };
            let r = find(self.after, table, id)?;
            let seen = self.window.timestamp(&r["last_seen"]).await?;
            let fingerprint = format!(
                "{:x}",
                Sha256::digest(
                    setjoin_mail_security::smime::first_pem_bytes(pem.as_bytes())
                        .ok_or("missing recipient bytes")?
                )
            );
            put(
                self.before,
                table,
                json!({"id":id,"owner_user_id":self.a.user,"source":"imported","label":label,"email":"person@example.net","fingerprint":fingerprint,"cert_pem":pem,"not_before":format!("{first}T00:00:00+00:00"),"not_after":format!("{last}T00:00:00+00:00"),"first_seen":stamp.unwrap_or_else(||seen.clone()),"last_seen":seen}),
            )?;
            Ok(json!({"status":"stored","email":"person@example.net"}))
        }
    }
    async fn migration(&mut self, received: &Value) -> Result<(u16, Value), BoxError> {
        let jobs = "migration_jobs";
        Ok(match self.action {
            "migration-start" => {
                let id = received["id"].as_i64().ok_or("migration admission id")?;
                let r = find(self.after, jobs, id)?;
                let created = self.window.timestamp(&r["created_at"]).await?;
                let started = self.window.timestamp(&r["started_at"]).await?;
                let ews = self.label == "ews";
                let (state, source, errors, cursor, config, completed) = if ews {
                    if !r["source_config_enc"].is_string() {
                        return Err("expected sealed EWS configuration".into());
                    }
                    ("failed","ews",json!(["connector: invalid EWS server URL: URL is not allowed (must be http/https to a public host)"]),json!("{}"),r["source_config_enc"].clone(),Value::Null)
                } else {
                    (
                        "completed",
                        "ics",
                        json!(["ics: no uploaded ICS data"]),
                        Value::Null,
                        Value::Null,
                        self.window.timestamp(&r["completed_at"]).await?,
                    )
                };
                rows(self.before,jobs)?.push(json!({"id":id,"user_id":self.a.user,"target_mailbox_id":self.a.mailbox,"source_type":source,"source_config_enc":config,"conflict_strategy":"skip","progress":{},"status":state,"error_log":errors,"resume_cursor":cursor,"created_at":created,"started_at":started,"completed_at":completed}));
                (201, json!({"id":id,"status":"pending"}))
            }
            "migration-resume" => {
                let id = self.id("migration-resume-a")?;
                let before = check::row_mut(&mut self.before[jobs], "id", &json!(id))?;
                before["status"] = json!("completed");
                before["resume_cursor"] = Value::Null;
                before["completed_at"] = self
                    .window
                    .timestamp(&find(self.after, jobs, id)?["completed_at"])
                    .await?;
                before["error_log"] = json!(["ics: no uploaded ICS data"]);
                (202, Value::Null)
            }
            "migration-pause" | "migration-cancel" => {
                let paused = self.action == "migration-pause";
                let id = self.id("migration-control-a")?;
                let row = check::row_mut(&mut self.before[jobs], "id", &json!(id))?;
                row["status"] = if paused {
                    json!("paused")
                } else {
                    json!("cancelled")
                };
                (if paused { 202 } else { 204 }, Value::Null)
            }
            "migration-delete" => {
                let removed: Vec<_> = rows(self.before, jobs)?
                    .iter()
                    .filter(|j| {
                        j["user_id"] == self.a.user
                            && matches!(
                                j["status"].as_str(),
                                Some("completed" | "failed" | "cancelled")
                            )
                    })
                    .map(|r| r["id"].clone())
                    .collect();
                rows(self.before, jobs)?.retain(|j| !removed.contains(&j["id"]));
                rows(self.before, "migration_source_instances")?
                    .retain(|s| !removed.contains(&s["job_id"]));
                (200, json!({"deleted":removed.len()}))
            }
            "migration-test-imap" => (
                200,
                json!({"success":false,"error":"Could not connect to the source server. Verify the server address and credentials."}),
            ),
            "migration-upload" => {
                let mut sizes = json!({"ics_size":0,"vcf_size":0});
                for (key, data) in files(self.label) {
                    sizes[format!("{key}_size")] = json!(data.len());
                }
                (200, sizes)
            }
            _ => return Err("unhandled migration".into()),
        })
    }

    async fn read(
        &mut self,
        response: &Value,
        message: i64,
        again: bool,
    ) -> Result<Value, BoxError> {
        if again {
            return Ok(json!({"status":"already_sent"}));
        }
        match self.label {
            "policy-never" => return Ok(json!({"status":"suppressed","reason":"policy_never"})),
            "success" => return Ok(json!({"status":"declined","reason":"no_consent"})),
            _ => {}
        }
        let (mdn, date) = validate_mdn(self.c, self.a, message, self.started, response).await?;
        let original = "<idlogin4-receipt-a@source.test>";
        let boundary = "mdn-boundary-20384727";
        let mime=[
 "From: x@test".to_owned(),"To: sender@source.test".into(),format!("Message-ID: {mdn}"),format!("Date: {date}"),
 "Subject: Read: IDLOGIN4 receipt".into(),"MIME-Version: 1.0".into(),
 format!("Content-Type: multipart/report; report-type=disposition-notification; boundary=\"{boundary}\""),
 String::new(),format!("--{boundary}"),"Content-Type: text/plain; charset=utf-8".into(),String::new(),format!("Your message was displayed on {date}"),
 format!("--{boundary}"),"Content-Type: message/disposition-notification".into(),String::new(),
 "Reporting-UA: mailserver; JMAP Webmail".into(),"Original-Recipient: rfc822;x@test".into(),"Final-Recipient: rfc822;x@test".into(),
 format!("Original-Message-ID: {original}"),"Disposition: manual-action/MDN-sent-manually; displayed".into(),format!("--{boundary}--")
 ].join("\r\n");
        let when = self
            .window
            .timestamp(&self.after["outbound_queue"][0]["queued_at"])
            .await?;
        rows(self.before,"outbound_queue")?.push(json!({"message_id":mdn,"raw_ref":mime,"status":"pending","queued_at":when,"next_attempt_at":when,"attempt_count":0,"dkim_signed":false,"forward_unwrap_links":false,"from_addr":"x@test","rcpt_addrs":["sender@source.test"],"dedup_key":null,"delivered_at":null,"last_error":null,"mailbox_id":null,"message_pk":null}));
        rows(self.before,"read_receipts")?.push(json!({"message_id":message,"recipient_email":"x@test","read_at":when,"received_at":"2026-10-01T10:00:00+00:00","ip_address":null,"user_agent":null}));
        Ok(json!({"status":"sent","mdnMessageId":mdn}))
    }
    pub async fn success(
        &mut self,
        reply: &admin::Reply,
        cut: bool,
        message: Option<&i64>,
        policy: Option<&i64>,
        again: bool,
    ) -> Result<(u16, Value), BoxError> {
        let label = self.label;
        let id = if matches!(self.action, "org" | "tips") {
            self.a.user
        } else {
            self.ids.first().ok_or("self-service fixture id")?.0
        };
        let value = match self.action {
            "app-list" | "cert-list" | "recipient-list" | "hook-list" | "migration-status" => {
                response::list(self.action, label, id, self.before)?
            }
            "org" => response::organization(self.a, self.b, label, self.emails),
            "tips" => response::tips(label, self.emails),
            "dlp" if label == "violation" => {
                json!({"action":"block","policyId":policy.ok_or("test policy")?,"violated":true,"policyName":"IDLOGIN4 policy","reasonKind":"content"})
            }
            "dlp" => json!({"violated":false}),
            "app-create" => {
                let body = if cut { None } else { Some(reply.json()?) };
                return Ok((201, self.add_app(body.as_ref()).await?));
            }
            "app-revoke" => {
                check::row_mut(&mut self.before["app_passwords"], "id", &json!(id))?["revoked"] =
                    json!(true);
                return Ok((204, Value::Null));
            }
            "hook-create" => {
                let received = reply.json()?;
                let (id, encoded) = validate_hook(self.c, self.a, &received, self.started).await?;
                let table = "webhook_subscriptions";
                let r = find(self.after, table, id)?;
                let created = self.window.timestamp(&r["created_at"]).await?;
                let url = "https://example.net/new-hook";
                rows(self.before,table)?.push(json!({"id":id,"user_id":self.a.user,"url":url,"scope":"self","event_types":["mail.received"],"is_active":true,"max_retries":12,"retry_enabled":true,"created_at":created,"updated_at":created,"secret":null,"secret_enc":encoded,"secret_key_id":"v1","prev_secret":null,"prev_secret_enc":null,"prev_secret_key_id":null}));
                return Ok((
                    201,
                    json!({"id":id,"scope":"self","url":url,"secret":received["secret"]}),
                ));
            }
            "hook-delete" => {
                remove(self.before, "webhook_subscriptions", id)?;
                return Ok((204, Value::Null));
            }
            "cert-delete" | "cert-default" => {
                let table = "user_smime_certs";
                let remove_key = self.action == "cert-delete";
                if remove_key {
                    remove(
                        self.before,
                        table,
                        if label == "non-default" {
                            self.id("cert-survivor")?
                        } else {
                            id
                        },
                    )?;
                }
                if label != "non-default" && label != "no-survivor" {
                    let survivor = self.id("cert-survivor")?;
                    for row in rows(self.before, table)?
                        .iter_mut()
                        .filter(|v| v["user_id"] == self.a.user)
                    {
                        row["is_default"] = json!(row["id"] == survivor);
                    }
                }
                if remove_key {
                    json!({"status":"deleted"})
                } else {
                    json!({"ok":true})
                }
            }
            "cert-upload" | "recipient-upload" => self.certificate().await?,
            "recipient-delete" => {
                remove(self.before, "recipient_smime_certs", id)?;
                json!({"status":"deleted"})
            }
            "receipt" => {
                self.read(&reply.json()?, *message.ok_or("receipt source")?, again)
                    .await?
            }
            _ => {
                return self
                    .migration(&if self.action == "migration-start" {
                        reply.json()?
                    } else {
                        Value::Null
                    })
                    .await
            }
        };
        Ok((200, value))
    }
}

fn files(label: &str) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    [("ics", UPLOAD_ICS), ("vcf", UPLOAD_VCF)]
        .into_iter()
        .filter(move |(name, _)| {
            label != "empty-file"
                && !(label == "ics-only" && *name == "vcf")
                && !(label == "vcf-only" && *name == "ics")
        })
}

pub(super) fn storage(
    store: &UploadStore,
    label: &str,
    job: i64,
    round: usize,
    accepted: bool,
) -> Result<(), BoxError> {
    let mut attempts = vec![];
    let mut objects = std::collections::BTreeMap::new();
    if accepted || matches!(label, "store-error" | "store-vcf-error") {
        for _ in 0..=round {
            for (name, text) in files(label) {
                let path = format!("/mailblobs/migration/upload/{job}/{name}");
                let body = json!({"length":text.len(),"sha256":format!("{:x}",Sha256::digest(text.as_bytes()))});
                attempts
                    .push(json!({"uri":path,"method":"PUT","body":body,"signature_valid":true}));
                if label == "store-error" || label == "store-vcf-error" && name == "vcf" {
                    break;
                }
                objects.insert(path, body);
            }
        }
    }
    check::same(
        "signed upload attempts",
        &json!({"attempts":attempts,"objects":objects}),
        &store.snapshot()?,
    )?;
    Ok(())
}
