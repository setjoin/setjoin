//! HTTP contracts for upgrade reads, planning and operator-supplied recovery evidence.
use super::*;
use cases::{DIGEST, PROOF_ID, REASON, SET_ID};

pub(super) fn tables(queries: &mut Vec<(&'static str, String)>) {
    for (name, key) in [
        ("upgrade_control_state", "singleton"),
        ("upgrade_release_catalog", "release_id"),
        ("upgrade_readiness", "release_id"),
        ("upgrade_challenges", "id"),
        ("upgrade_elevations", "id"),
        ("upgrade_intents", "id"),
        ("upgrade_intent_events", "id"),
        ("upgrade_recovery_sets", "recovery_set_id"),
        ("upgrade_restore_proofs", "proof_id"),
        ("audit_policy", "id"),
    ] {
        queries.push((
            name,
            format!("SELECT to_jsonb(r)::text FROM {name} r ORDER BY {key}"),
        ));
    }
}

impl Attempt<'_> {
    pub(super) async fn upgrades(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let invalid = |detail: &str| self.reply.problem(&check::problem(400, "", detail));
        let reducer = |status, code, detail| {
            self.reply
                .problem(&admin::reducer(status, self.path, code, detail))
        };
        match (self.action, self.label) {
            (
                _,
                "bad-json" | "array-body" | "unknown-field" | "null-body" | "bad-type"
                | "float-schema" | "bad-time" | "bad-checks" | "bad-schedule",
            ) => invalid("invalid upgrade request"),
            (_, "two-values") => invalid("upgrade request must contain one JSON object"),
            (_, "no-reason-header" | "reason-mismatch" | "reason-short") => invalid(
                "body reason must exactly match X-Audit-Reason and contain 8-1024 safe characters",
            ),
            (_, "reason-required") => {
                let mut row =
                    admin::audit(self.actor.user, "sensitive_action.reason_missing", "", 0);
                row["target_id"] = Value::Null;
                row["ip"] = json!("127.0.0.1");
                row["notes"] = json!("system.upgrade");
                effects.audit.push(row);
                effects.commands.push("reason_missing");
                invalid("reason_required")
            }
            (_, "zero" | "word" | "huge" | "padded") => invalid("invalid upgrade intent id"),
            (_, "scoped") => reducer(403, "BZ250", "forbidden"),
            ("upgrades-console", "success") => self.reply.expect(
                200,
                &json!({
                    "schemaVersion":1,"flags":{"catalog":true,"execution":true},
                    "releases":[],"recoverySet":null,"intent":null,"history":[]
                }),
            ),
            ("upgrades-recovery-context", "success") => self.context(state).await,
            ("upgrades-intent-read" | "upgrades-diagnostics", "success") => {
                check::reply(
                    self.reply.status,
                    &self.reply.headers,
                    &self.reply.bytes,
                    200,
                    Some("application/json"),
                )?;
                check::api_headers(&self.reply.headers, admin::REQUEST, &[])?;
                if !self.reply.bytes.is_empty() {
                    return Err("unknown intent must have an empty representation".into());
                }
                Ok(())
            }
            ("upgrades-preview", "ready") => self.preview(state).await,
            (
                "upgrades-preview" | "upgrades-challenge" | "upgrades-intent-request",
                "success" | "repeat",
            ) => reducer(422, "BZ245", "unprocessable"),
            ("upgrades-preview", "schedule") => reducer(400, "BZ251", "invalidArguments"),
            ("upgrades-challenge", "schedule") => {
                invalid("body idempotencyKey must exactly match Idempotency-Key")
            }
            ("upgrades-challenge" | "upgrades-intent-request", "key-mismatch") => {
                invalid("body idempotencyKey must exactly match Idempotency-Key")
            }
            ("upgrades-challenge", "key-nil") => invalid("invalid Idempotency-Key"),
            ("upgrades-challenge" | "upgrades-intent-request", "bad-digest") => {
                invalid("invalid upgrade preview digest")
            }
            ("upgrades-intent-request", "key-nil" | "bad-elevation") => {
                invalid("invalid upgrade elevation id")
            }
            ("upgrades-intent-cancel", "success" | "repeat") => reducer(409, "BZ242", "conflict"),
            ("upgrades-intent-cancel", "bad-generation") => {
                invalid("invalid upgrade state generation")
            }
            ("upgrades-challenge-complete", "bad-id" | "nil-id" | "no-id") => {
                invalid("invalid upgrade challenge id")
            }
            ("upgrades-challenge-complete", "success" | "repeat") => {
                reducer(403, "BZ250", "forbidden")
            }
            (
                "upgrades-challenge-complete",
                "weak" | "stale" | "single-factor" | "no-mfa" | "aal1" | "extensions"
                | "duplicates",
            ) => self.reply.problem(&check::problem(
                403,
                "",
                "fresh AAL2 step-up with two verified factors is required",
            )),
            ("upgrades-recovery-set", "bad-digest") => {
                invalid("invalid recovery-set manifest digest")
            }
            ("upgrades-recovery-set", "bad-identity") => invalid("invalid recovery-set identity"),
            ("upgrades-recovery-set", "huge-schema") => {
                self.reply
                    .problem(&check::problem(500, "", "upgrade control operation failed"))
            }
            ("upgrades-recovery-set", "no-checks" | "short-checks" | "stale") => {
                reducer(400, "BZ251", "invalidArguments")
            }
            ("upgrades-recovery-set", "wrong-timeline") => reducer(422, "BZ245", "unprocessable"),
            ("upgrades-restore-proof", "bad-identity") => invalid("invalid restore-proof identity"),
            ("upgrades-restore-proof", "no-set") => reducer(409, "BZ243", "conflict"),
            ("upgrades-recovery-set", "success" | "repeat") => {
                self.recovery_set(state, effects).await
            }
            ("upgrades-restore-proof", "success" | "repeat") => {
                self.restore_proof(state, effects).await
            }
            _ => Err("unhandled upgrade case".into()),
        }
    }

    async fn context(&self, state: &Value) -> Result<(), BoxError> {
        let control = &state["upgrade_control_state"][0];
        let mut ids = vec![
            format!("user:{}", self.actor.user),
            format!("user:{}", self.other.user),
            format!("mailbox:{}", self.actor.mailbox),
            format!("mailbox:{}", self.other.mailbox),
        ];
        ids.sort();
        let schema: i64 = self
            .window
            .db
            .query_one("SELECT max(version)::bigint FROM schema_migrations", &[])
            .await?
            .get(0);
        let expected = json!({
            "installationId":control["installation_id"],"timelineId":control["timeline_id"],
            "schemaVersion":schema,"counts":{"users":2,"mailboxes":2,"blobs":0,"blobBytes":0},
            "representativeIds":ids
        });
        self.reply.expect(200, &expected)?;
        verify_schema(&self.reply.json()?, schema)?;
        Ok(())
    }

    async fn preview(&self, state: &Value) -> Result<(), BoxError> {
        use sha2::{Digest, Sha256};
        let control = &state["upgrade_control_state"][0];
        let set = &state["upgrade_recovery_sets"][0];
        let updated = state["upgrade_readiness"][0]["updated_at"]
            .as_str()
            .ok_or("missing readiness")?;
        let expires = pg_time(self.window.db, updated, "5 minutes").await?;
        let payload = json!({
            "schemaVersion":1,"installationId":control["installation_id"],
            "actorId":self.actor.user.to_string(),"releaseId":"rel-1","targetVersion":"2.2.0",
            "channel":"community","manifestDigest":DIGEST,"catalogGeneration":"1",
            "readinessGeneration":"1","recoverySetId":SET_ID,"recoverySetDigest":DIGEST,
            "recoverySetExpiresAt":set["expires_at"],"policyGeneration":control["policy_generation"].to_string(),
            "approvalRequired":false,"sourceVersion":"2.1.3","sourceSchemaVersion":"7","targetSchemaVersion":"8",
            "reason":REASON,"scheduleAt":null,"expiresAt":expires
        });
        // The digest covers PostgreSQL's jsonb text form of the expected plan.
        let text: String = self
            .window
            .db
            .query_one("SELECT $1::text::jsonb::text", &[&payload.to_string()])
            .await?
            .get(0);
        self.reply.expect(200,&json!({"preview":payload,"previewDigest":format!("{:x}",Sha256::digest(text.as_bytes())),"expiresAt":expires}))
    }

    async fn recovery_set(&self, state: &mut Value, effects: &mut Effects) -> Result<(), BoxError> {
        let body: Value = serde_json::from_str(self.body)?;
        let expires = pg_time(
            self.window.db,
            body["expiresAt"].as_str().ok_or("expiry")?,
            "0 seconds",
        )
        .await?;
        let control = &state["upgrade_control_state"][0];
        // The reducer returns the prior result without auditing on an
        // identical retry. The admin transaction rolls back that no-op.
        if !self.repeat {
            effects.commands.push("upgrade_recovery_set_record");
            let recorded = self
                .window
                .timestamp(&self.after["upgrade_recovery_sets"][0]["recorded_at"])
                .await?;
            let created = pg_time(
                self.window.db,
                body["createdAt"].as_str().ok_or("creation time")?,
                "0 seconds",
            )
            .await?;
            let mut row = admin::audit(
                self.actor.user,
                "upgrade_recovery_set_verified",
                "upgrade_recovery_set",
                0,
            );
            row["target_id"] = Value::Null;
            row["after_state"] = json!({"recoverySetId":SET_ID,"manifestDigest":DIGEST,"timelineId":control["timeline_id"],"expiresAt":expires});
            effects.audit.push(row);
            effects.notify.push(event(
                "upgrade_recovery_set_changed",
                json!({"recovery_set_id":SET_ID,"status":"verified"}),
            ));
            let set = json!({"recovery_set_id":SET_ID,"installation_id":control["installation_id"],
                "timeline_id":control["timeline_id"],"source_release_id":"rel-0","schema_version":7,
                "manifest_digest":format!("\\x{DIGEST}"),"status":"verified","checks":body["checks"],
                "created_at":created,"expires_at":expires,"recorded_at":recorded,"recorded_by_user_id":self.actor.user});
            state["upgrade_recovery_sets"]
                .as_array_mut()
                .ok_or("sets")?
                .push(set);
        }
        self.reply.expect(201,&json!({"recoverySetId":SET_ID,"manifestDigest":DIGEST,"status":"verified","expiresAt":expires,"replayed":self.repeat}))
    }

    async fn restore_proof(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let body: Value = serde_json::from_str(self.body)?;
        let proved = pg_time(
            self.window.db,
            body["provedAt"].as_str().ok_or("proof time")?,
            "0 seconds",
        )
        .await?;
        if !self.repeat {
            let recorded = self
                .window
                .timestamp(&self.after["upgrade_restore_proofs"][0]["recorded_at"])
                .await?;
            let proof = json!({"proof_id":PROOF_ID,"recovery_set_id":SET_ID,"target_id":"target-1",
                "checks":body["checks"],"proved_at":proved,"recorded_at":recorded,"recorded_by_user_id":self.actor.user});
            state["upgrade_restore_proofs"]
                .as_array_mut()
                .ok_or("proofs")?
                .push(proof);
        }
        // This reducer records both attempts, while the proof itself stays unique.
        effects.commands.push("upgrade_restore_proof_record");
        let result = json!({"proofId":PROOF_ID,"recoverySetId":SET_ID,"targetId":"target-1","provedAt":proved});
        let mut row = admin::audit(
            self.actor.user,
            "upgrade_restore_proof_recorded",
            "upgrade_recovery_set",
            0,
        );
        row["target_id"] = Value::Null;
        row["after_state"] = result.clone();
        effects.audit.push(row);
        self.reply.expect(201, &result)
    }
}

pub fn verify_schema(context: &Value, version: i64) -> Result<(), BoxError> {
    if context.get("schemaVersion").and_then(Value::as_i64) != Some(version) {
        return Err("schema version does not match the live database".into());
    }
    Ok(())
}
