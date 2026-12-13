//! Recovery incident administration and worker transaction checks.
use super::*;
const INCIDENTS: &str = "mail_recovery_incidents";
const ACCOUNTS: &str = "mail_recovery_incident_accounts";
const UPLOADS: &str = "mail_recovery_upload_sessions";
const CHANGED: &str = "mail_recovery_incident_changed";
const OPEN: &str = "455abcde-abcd-4abc-8abc-000000000041";
const OPEN_KEY: &str = "45500000-0000-4000-8000-000000000042";

pub(super) fn tables(queries: &mut Vec<(&'static str, String)>, actor: &Account, other: &Account) {
    let scope = format!("mailbox_id IN({},{})", actor.mailbox, other.mailbox);
    for (name, key) in [
        ("upgrade_control_state", "singleton"),
        (INCIDENTS, "id"),
        (ACCOUNTS, "incident_id,mailbox_id"),
        (UPLOADS, "id"),
        ("mail_recovery_quarantine_artifacts", "id"),
        ("mail_recovery_ledger", "quarantine_id"),
        ("continuity_client_witnesses", "mailbox_id,token_sha256"),
    ] {
        let filter = if matches!(name, INCIDENTS | "upgrade_control_state") {
            ""
        } else {
            &format!("WHERE {scope}")
        };
        queries.push((
            name,
            format!("SELECT to_jsonb(r)::text FROM {name} r {filter} ORDER BY {key}"),
        ));
    }
    for (name, key, filter) in [
        ("messages", "id", scope.clone()),
        ("tags", "id", scope.clone()),
        (
            "mailboxes",
            "id",
            format!("user_id IN({},{})", actor.user, other.user),
        ),
        (
            "jmap_changes_journal",
            "mailbox_id,state_seq,entity_id",
            scope.clone(),
        ),
        (
            "imap_membership_uid_ledger",
            "message_id,tag_id",
            format!("tag_id IN(SELECT id FROM tags WHERE {scope})"),
        ),
        (
            "message_tags",
            "message_id,tag_id",
            format!("message_id IN(SELECT id FROM messages WHERE {scope})"),
        ),
        (
            "message_attachments",
            "id",
            format!("message_id IN(SELECT id FROM messages WHERE {scope})"),
        ),
        ("blobs", "sha256", "sha256=repeat('e5',32)".to_owned()),
    ] {
        queries.push((
            name,
            format!("SELECT to_jsonb(r)::text FROM {name} r WHERE {filter} ORDER BY {key}"),
        ));
    }
}

impl Attempt<'_> {
    pub(super) async fn recovery(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let invalid = |detail: &str| self.reply.problem(&check::problem(400, "", detail));
        let forbidden = |code| {
            self.reply
                .problem(&admin::reducer(403, self.path, code, "access denied"))
        };
        // For both wire cuts the HTTP layer must report an unknown outcome.
        // Only the committed side gets to advance the independent expected state.
        match self.fault {
            Some("statement-failure" | "no-notify") => {
                return self.reply.problem(&check::problem(
                    500,
                    "",
                    "recovery control operation failed",
                ))
            }
            Some("commit-before") => return Ok(()),
            Some("commit-after") | None => {}
            _ => return Err("unknown transaction fault".into()),
        }
        match (self.action, self.label) {
            (_, "scoped" | "self" | "fork-without-consent") => forbidden("BZ003"),
            (_, "infected" | "unapproved") => forbidden("BZ002"),
            (_, "missing" | "wrong-evidence") => {
                self.reply
                    .problem(&admin::reducer(400, self.path, "BZ251", "invalidArguments"))
            }
            ("recovery-list", "invalid") => invalid("invalid recovery list limit"),
            ("recovery-list", "bad-status") => invalid("invalid recovery incident status"),
            ("recovery-list", "bad-cursor") => invalid("invalid recovery list cursor"),
            ("recovery-list", "success" | "filtered" | "large") => self.list_incidents(state),
            ("recovery-signals", "invalid") => invalid("invalid continuity signal limit"),
            ("recovery-signals", "success") => {
                let control = &state["upgrade_control_state"][0];
                self.reply.expect(
                    200,
                    &json!({
                        "installationId":control["installation_id"],
                        "localTimelineGeneration":control["timeline_generation"].to_string(),
                        "lastWallClock":control["continuity_last_wall_clock"],
                        "lastBootEpoch":control["continuity_last_boot_epoch"],
                        "lastBootAt":control["continuity_last_boot_at"],
                        "restoreDeclaredAt":control["continuity_restore_declared_at"],
                        "signals":[]
                    }),
                )
            }
            ("recovery-artifacts", "invalid" | "wrapped" | "nil") | (_, "bad-id") => {
                invalid("invalid recovery identifier")
            }
            ("recovery-artifacts", "invalid-limit") => invalid("invalid recovery artifact limit"),
            ("recovery-artifacts", "success" | "urn" | "compact") => {
                let id = if self.label == "success" {
                    "45500000-0000-4000-8000-000000000011"
                } else {
                    "455abcde-abcd-4abc-8abc-000000000011"
                };
                self.reply.expect(200, &json!({"incidentId":id,"list":[]}))
            }
            (_, "invalid" | "unknown-field") => invalid("invalid recovery request"),
            (_, "bad-reason") => invalid(
                "body reason must exactly match X-Audit-Reason and contain 8-1024 safe characters",
            ),
            ("recovery-open", "bad-scope") => invalid("invalid recovery incident scope"),
            ("recovery-open", "bad-mailbox") => invalid("invalid recovery mailbox id"),
            ("recovery-open", "bad-evidence" | "bad-expiry") => {
                invalid("invalid recovery incident evidence or expiry")
            }
            ("recovery-open", "no-step-up") => self.reply.problem(&check::problem(
                403,
                "",
                "fresh AAL2 step-up with two verified factors is required",
            )),
            (
                "recovery-open",
                "success" | "repeat" | "compact-incident" | "approval" | "short-expiry",
            ) => self.open_incident(state, effects).await,
            ("recovery-approve" | "recovery-close", "success" | "repeat") => {
                self.transition_incident(state, effects).await
            }
            ("recovery-accept", "bad-resolution") => invalid("invalid recovery resolution"),
            ("recovery-accept", "success" | "repeat" | "fork-consented") => {
                self.accept(state, effects).await
            }
            _ => Err("unknown recovery case".into()),
        }
    }

    fn list_incidents(&self, state: &mut Value) -> Result<(), BoxError> {
        let ids: &[i32] = match self.label {
            "filtered" => &[1],
            "large" => &[63, 62, 61],
            "success" => &[],
            _ => return Err("unknown incident query".into()),
        };
        let mut list = vec![];
        for n in ids {
            let id = format!("45500000-0000-4000-8000-{n:012}");
            let row = check::row_mut(&mut state[INCIDENTS], "id", &json!(id))?;
            list.push(json!({
                "id":id,"status":row["status"],"minimumTimeline":"1","maximumTimeline":"2",
                "reason":row["reason"],"openedBy":self.other.user.to_string(),
                "approvalRequired":false,"approvedBy":null,"expiresAt":row["expires_at"],
                "createdAt":row["created_at"],"mailboxCount":0,
                "counts":{"uploading":0,"quarantined":0,"accepted":0,"rejected":0,"deduplicated":0}
            }));
        }
        if self.label == "large" {
            check::header(&self.reply.headers, "transfer-encoding", Some("chunked"))?;
            check::header(&self.reply.headers, "content-length", None)?;
        }
        self.reply.expect(200, &json!({"list":list}))
    }

    pub(super) fn write_result(&self, status: u16, body: &Value) -> Result<(), BoxError> {
        if self.fault == Some("commit-after") {
            Ok(())
        } else {
            self.reply.expect(status, body)
        }
    }

    async fn transition_incident(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let approve = self.action == "recovery-approve";
        let action = if approve {
            "mail_recovery_incident_approve"
        } else {
            "mail_recovery_incident_close"
        };
        let id = self.case.fill.first().ok_or("incident id")?;
        let body: Value = serde_json::from_str(self.body)?;
        effects.commands.push(action);
        if !self.repeat {
            let row = check::row_mut(&mut state[INCIDENTS], "id", &json!(id))?;
            if approve {
                row["approved_by"] = json!(self.actor.user);
                row["approved_at"] = self
                    .window
                    .timestamp(&self.after[INCIDENTS][0]["approved_at"])
                    .await?;
            } else {
                let closed = self
                    .window
                    .timestamp(&self.after[INCIDENTS][0]["closed_at"])
                    .await?;
                row["status"] = json!("closed");
                row["closed_at"] = closed.clone();
                row["closed_by"] = json!(self.actor.user);
                row["close_reason"] = body["reason"].clone();
                let session = check::row_mut(&mut state[UPLOADS], "incident_id", &json!(id))?;
                session["status"] = json!("aborted");
                session["terminal_reason"] = json!("incident_closed");
                session["updated_at"] = closed;
                effects
                    .notify
                    .push(event(CHANGED, json!({"incident_id":id,"status":"closed"})));
            }
            effects.audit.push(
                self.incident_audit(action, json!({"incidentId":id,"reason":body["reason"]})),
            );
        }
        let result = if approve {
            json!({"id":id,"approvedBy":self.actor.user.to_string(),"replayed":self.repeat})
        } else {
            json!({"id":id,"status":"closed","replayed":self.repeat})
        };
        self.write_result(200, &result)
    }

    fn incident_audit(&self, action: &str, detail: Value) -> Value {
        let mut audit = admin::audit(self.actor.user, action, "mail_recovery_incident", 0);
        audit["target_id"] = Value::Null;
        audit["after_state"] = detail;
        audit
    }

    async fn open_incident(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let request: Value = serde_json::from_str(self.body)?;
        let expires = pg_time(
            self.window.db,
            request["expiresAt"].as_str().ok_or("expiry")?,
            "0 seconds",
        )
        .await?;
        let approval = self.label == "approval";
        let mut result =
            json!({"id":OPEN,"status":"open","replayed":self.repeat,"expiresAt":expires});
        let command = "mail_recovery_incident_open";
        effects.commands.push(command);
        if !self.repeat {
            result["approvalRequired"] = json!(approval);
            let created = self
                .window
                .timestamp(&self.after[INCIDENTS][0]["created_at"])
                .await?;
            let installation = state["upgrade_control_state"][0]["installation_id"].clone();
            let incident = json!({
                "id":OPEN,"installation_id":installation,"minimum_timeline":1,"maximum_timeline":2,
                "status":"open","reason":request["reason"],"opened_by":self.actor.user,
                "step_up_binding":binding(self.bearer,self.actor.user)?,"approval_required":approval,
                "approved_by":null,"approved_at":null,"expires_at":expires,"idempotency_key":OPEN_KEY,
                "created_at":created,"closed_at":null,"closed_by":null,"close_reason":null
            });
            state[INCIDENTS]
                .as_array_mut()
                .ok_or("incidents")?
                .push(incident);
            state[ACCOUNTS].as_array_mut().ok_or("incident accounts")?.push(json!({
                "incident_id":OPEN,"mailbox_id":self.other.mailbox,"affected_user_id":self.other.user,
                "evidence_token_sha256":format!("\\x{}","aa".repeat(32))
            }));
            effects.audit.push(self.incident_audit(
                command,
                json!({
                    "incidentId":OPEN,"mailboxCount":1,"minimumTimeline":"1","maximumTimeline":"2",
                    "approvalRequired":approval,"expiresAt":expires
                }),
            ));
            effects
                .notify
                .push(event(CHANGED, json!({"incident_id":OPEN,"status":"open"})));
        }
        self.write_result(201, &result)
    }
}

fn binding(bearer: &str, actor: i64) -> Result<String, BoxError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD.decode(bearer.split('.').nth(1).ok_or("missing JWT payload")?)?,
    )?;
    if claims["uid"] != actor {
        return Err("unexpected opening actor".into());
    }
    let issued = jiff::Timestamp::from_second(claims["iat"].as_i64().ok_or("invalid iat")?)?
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let nonce = claims["jti"].as_str().ok_or("missing jti")?;
    let message = format!("setjoin-mail-recovery-step-up-v1\n{actor}\n{nonce}\n{issued}\n{OPEN}");
    Ok(format!("\\x{:x}", Sha256::digest(message.as_bytes())))
}

/// Read the same isolated fixture back through the replacement pooled
/// connection after a statement failure or lost COMMIT response.
pub(super) async fn after_failure(
    address: std::net::SocketAddr,
    bearer: &str,
    state: &Value,
) -> Result<(), BoxError> {
    let mut list = vec![];
    let rows = state[INCIDENTS]
        .as_array()
        .ok_or("missing recovery incident snapshot")?;
    if rows.len() > 1 {
        return Err("ambiguous post-failure fixture".into());
    }
    for incident in rows {
        let count = |name: &str, statuses: &[&str]| -> Result<usize, BoxError> {
            Ok(state[name]
                .as_array()
                .ok_or("missing recovery child rows")?
                .iter()
                .filter(|row| {
                    row["incident_id"] == incident["id"]
                        && (statuses.is_empty()
                            || statuses.iter().any(|status| row["status"] == *status))
                })
                .count())
        };
        let artifact = "mail_recovery_quarantine_artifacts";
        list.push(json!({
            "id":incident["id"],"status":incident["status"],
            "minimumTimeline":"1","maximumTimeline":"2","reason":incident["reason"],
            "openedBy":incident["opened_by"].to_string(),"approvalRequired":incident["approval_required"],
            "approvedBy":incident["approved_by"].as_i64().map(|id|id.to_string()),
            "expiresAt":incident["expires_at"],"createdAt":incident["created_at"],
            "mailboxCount":count(ACCOUNTS,&[])?,
            "counts":{
                "uploading":count(UPLOADS,&["uploading","committing"])?,
                "quarantined":count(artifact,&["quarantined","fork_conflict"])?,
                "accepted":count(artifact,&["accepted"])?,
                "rejected":count(artifact,&["rejected","tampered"])?,
                "deduplicated":count(artifact,&["deduplicated"])?
            }
        }));
    }
    let request = Request::get("/api/admin/system/recovery/incidents")
        .header("host", "mail.test")
        .header("x-request-id", admin::REQUEST)
        .header("authorization", format!("Bearer {bearer}"))
        .body(common::full(""))?;
    let result = admin::Reply::read(common::send(address, request).await).await?;
    result.expect(200, &json!({"list":list}))
}
