//! Client updates and the retired maintenance endpoints.
use super::*;

// #760: a failed read must not look like an empty or partial fleet or history.
// Install faults only for the HTTP request in this case's disposable database.
pub(super) fn read_fault(action: &str, label: &str) -> Option<(&'static str, &'static str)> {
    match (action, label) {
        ("updates-history", "late-failure") => Some((
            "ALTER TABLE upgrade_history RENAME TO test_updates_history;
             CREATE VIEW upgrade_history WITH (security_invoker=true) AS
                SELECT id, from_version, to_version, mode, ddl_classification, status,
                       started_at, completed_at, downtime_ms,
                       CASE WHEN id = 9201 THEN (1 / (id - 9201))::text
                            ELSE error_message END AS error_message
                FROM test_updates_history ORDER BY started_at DESC;
             GRANT SELECT ON upgrade_history TO setjoin_worker",
            "DROP VIEW upgrade_history; ALTER TABLE test_updates_history RENAME TO upgrade_history",
        )),
        ("updates-history", "missing-version") => Some((
            "ALTER TABLE upgrade_history RENAME COLUMN from_version TO stored_version;
             ALTER TABLE upgrade_history ADD COLUMN from_version text
                 GENERATED ALWAYS AS (NULLIF(stored_version, 'v1')) STORED",
            "ALTER TABLE upgrade_history DROP COLUMN from_version;
             ALTER TABLE upgrade_history RENAME COLUMN stored_version TO from_version",
        )),
        ("updates-history", "bad-downtime") => Some((
            "ALTER TABLE upgrade_history RENAME COLUMN downtime_ms TO stored_ms;
             ALTER TABLE upgrade_history ADD COLUMN downtime_ms text DEFAULT 'unknown'",
            "ALTER TABLE upgrade_history DROP COLUMN downtime_ms;
             ALTER TABLE upgrade_history RENAME COLUMN stored_ms TO downtime_ms",
        )),
        ("updates-summary" | "updates-devices", "missing-fleet") => Some((
            "ALTER TABLE devices RENAME TO test_unavailable_devices",
            "ALTER TABLE test_unavailable_devices RENAME TO devices",
        )),
        ("updates-summary", "missing-version") => Some((
            "ALTER TABLE devices RENAME COLUMN app_version TO stored_version",
            "ALTER TABLE devices RENAME COLUMN stored_version TO app_version",
        )),
        ("updates-summary", "missing-platform") => Some((
            "ALTER TABLE devices RENAME COLUMN platform TO stored_platform",
            "ALTER TABLE devices RENAME COLUMN stored_platform TO platform",
        )),
        ("updates-summary" | "updates-devices", "bad-platform") => Some((
            "ALTER TABLE devices RENAME COLUMN platform TO stored_platform;
             ALTER TABLE devices ADD COLUMN platform bytea DEFAULT 'binary'",
            "ALTER TABLE devices DROP COLUMN platform;
             ALTER TABLE devices RENAME COLUMN stored_platform TO platform",
        )),
        _ => None,
    }
}

impl Attempt<'_> {
    pub(super) fn retired(&self) -> Result<(), BoxError> {
        let (kind, title, detail) = if self.action.starts_with("retired-upgrade-") {
            ("legacy-upgrade-retired","Legacy server upgrade retired","Gateway-managed server upgrades are retired because they cannot provide a complete application recovery point or crash-safe rollback.")
        } else {
            ("legacy-auto-update-retired","Legacy auto-update configuration retired","Path-based auto-update and its separate maintenance-window configuration are retired because they bypass signed releases, application recovery points, and transactional rollback.")
        };
        let mut expected = admin::typed(410, self.path, kind, title, detail);
        expected["remediation"]=json!("Open /admin/updates/server to preview or schedule a signed release. Use mailctl upgrade status --json for read-only host status and follow docs/guides/UPGRADE.md for operator recovery.");
        let language = if self.label == "accept-language" {
            "fr-CA"
        } else {
            "en"
        };
        check::reply(
            self.reply.status,
            &self.reply.headers,
            &self.reply.bytes,
            410,
            Some("application/problem+json"),
        )?;
        check::api_headers(
            &self.reply.headers,
            admin::REQUEST,
            &[("content-language", language)],
        )?;
        common::problem_bytes::check(410, &self.reply.bytes)?;
        Ok(check::same(
            "retirement notice",
            &expected,
            &self.reply.json()?,
        )?)
    }

    pub(super) async fn clients(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        if read_fault(self.action, self.label).is_some() {
            let problem = check::problem(500, "", "database error");
            if self.case.method == "HEAD" {
                let mut get = serde_json::to_vec(&problem)?;
                get.push(b'\n');
                check::reply(
                    self.reply.status,
                    &self.reply.headers,
                    &get,
                    500,
                    Some("application/problem+json"),
                )?;
                check::api_headers(&self.reply.headers, admin::REQUEST, &[])?;
                if !self.reply.bytes.is_empty() {
                    return Err("HEAD returned a database error body".into());
                }
                return Ok(());
            }
            return self.reply.problem(&problem);
        }
        match (self.action, self.label) {
            (
                "updates-push",
                "bad-json"
                | "bad-type"
                | "bad-float"
                | "null-id"
                | "zero-id"
                | "negative-id"
                | "id-overflow"
                | "null-ids"
                | "null-version"
                | "null-message"
                | "nul-version"
                | "nul-message"
                | "ambiguous-key"
                | "actor-key"
                | "positional"
                | "too-large"
                | "null-body"
                | "array-body"
                | "empty-body"
                | "folded"
                | "folded-only"
                | "unknown-key"
                | "duplicate-device-ids"
                | "escaped-duplicate"
                | "trailing"
                | "bad-surrogate"
                | "bad-utf8",
            ) => self.reply.problem(&check::problem(400, "", "invalid JSON")),
            ("updates-push", "missing" | "empty-ids") => {
                self.reply
                    .problem(&check::problem(400, "", "device_ids is required"))
            }
            ("updates-history", label) => {
                let ids: &[i64] = match label {
                    "empty" => &[],
                    "null-downtime" => &[9201, 9202],
                    "success" | "scoped" => &[9203, 9202, 9201],
                    _ => return Err("unknown upgrade history fixture".into()),
                };
                let mut rows = vec![];
                for id in ids {
                    let h = check::row_mut(&mut state["upgrade_history"], "id", &json!(id))?;
                    let mut item = json!({
                        "id":id,"from_version":h["from_version"],"to_version":h["to_version"],
                        "mode":h["mode"],"ddl_classification":h["ddl_classification"],"status":h["status"],
                        "started_at":utc(&h["started_at"])?,"completed_at":utc(&h["completed_at"])?,
                        "downtime_ms":h["downtime_ms"].as_i64().unwrap_or(0)
                    });
                    if let Some(error) = h["error_message"].as_str().filter(|s| !s.is_empty()) {
                        item["error_message"] = json!(error);
                    }
                    rows.push(item);
                }
                self.reply.expect(200, &json!(rows))?;
                if label != "null-downtime"
                    && label != "empty"
                    && !std::str::from_utf8(&self.reply.bytes)?.contains("boom <x> & y")
                {
                    return Err(
                        "ordinary JSON strings must preserve literal HTML punctuation".into(),
                    );
                }
                Ok(())
            }
            ("updates-summary", label) => {
                let (total, versions, platforms) = match label {
                    "success" => (
                        6,
                        json!([{"version":"v1.0","count":3},{"version":"v2.0","count":2},{"version":"unknown","count":1}]),
                        json!([{"platform":"ios","count":3},{"platform":"android","count":2},{"platform":"macos","count":1}]),
                    ),
                    "null-platform" => (
                        6,
                        json!([{"version":"v1.0","count":4},{"version":"v2.0","count":2}]),
                        json!([{"platform":"ios","count":3},{"platform":"unknown","count":2},{"platform":"android","count":1}]),
                    ),
                    "scoped" => (
                        1,
                        json!([{"version":"v3.0","count":1}]),
                        json!([{"platform":"linux","count":1}]),
                    ),
                    "empty" => (0, Value::Null, Value::Null),
                    _ => return Err("unknown summary case".into()),
                };
                self.reply.expect(200,&json!({"total_devices":total,"up_to_date":total,"outdated":0,"critical":0,"by_version":versions,"by_platform":platforms}))
            }
            ("updates-devices", label) => {
                let (ids, limit, offset): (&[i64], i32, i32) = match label {
                    "empty" => (&[], 50, 0),
                    "scoped" => (&[9199], 50, 0),
                    "paging" => (&[9102, 9101], 2, 1),
                    "huge-offset" => (&[], 5, 1_000_000),
                    "null-seen" | "after-push" => (&[9101], 50, 0),
                    "null-name" => (&[9102, 9103, 9101], 50, 0),
                    "null-os" => (&[9101, 9102], 50, 0),
                    "success" | "bad-paging" | "big-limit" => (&[9103, 9102, 9101, 9104], 50, 0),
                    _ => return Err("unknown device list case".into()),
                };
                let mut devices = vec![];
                for id in ids {
                    let d = check::row_mut(&mut state["devices"], "id", &json!(id))?;
                    let owner = if label == "scoped" {
                        self.other.user
                    } else {
                        self.actor.user
                    };
                    if d["user_id"] != owner {
                        return Err("fixture device has the wrong owner".into());
                    }
                    let text = |key: &str| d[key].as_str().unwrap_or_default();
                    devices.push(json!({
                       "id":id,"name":text("device_name"),"platform":text("platform"),
                       "app_version":text("app_version"),"os_version":text("os_version"),
                       "last_seen":utc(&d["last_seen"])?.unwrap_or_default(),"status":"up_to_date"
                    }));
                }
                self.reply.expect(
                    200,
                    &json!({"devices":devices,"limit":limit,"offset":offset}),
                )
            }
            (
                "updates-push",
                "success" | "durable" | "scoped" | "repeat" | "ids-only" | "at-limit",
            ) => self.enqueued(state, effects).await,
            _ => Err("unhandled client case".into()),
        }
    }

    async fn enqueued(&self, state: &mut Value, effects: &mut Effects) -> Result<(), BoxError> {
        match self.fault {
            Some("statement-failure" | "no-notify") => {
                return self
                    .reply
                    .problem(&check::problem(500, "", "database error"));
            }
            // check_commit already required a 503 and the operation ID.
            Some("commit-before") => return Ok(()),
            Some("commit-after") => {}
            None => self.reply.empty(204)?,
            Some(fault) => return Err(format!("unexpected push fault {fault}").into()),
        }
        let request: Value = serde_json::from_str(self.body)?;
        let count = request["device_ids"].as_array().ok_or("device ids")?.len();
        let payload = json!({"actor_id":self.actor.user,"device_ids":request["device_ids"],"count":count,
            "version":request["version"].as_str().unwrap_or_default(),"message":request["message"].as_str().unwrap_or_default()});
        let job = append_id(state, self.after, "work_items")?;
        let created = self.window.timestamp(&job["created_at"]).await?;
        state["work_items"]
            .as_array_mut()
            .ok_or("work items")?
            .push(json!({
                "id":job["id"],"kind":"updates.push_notify","payload":payload,
                "idempotency_key":null,"priority":0,"status":"pending","attempts":0,
                "max_attempts":5,"claim_generation":0,"lease_expires_at":null,"locked_by":null,
                "last_error":null,"run_at":created,"created_at":created,"updated_at":created
            }));
        let wake = append_id(state, self.after, "work_intents")?;
        state["work_intents"]
            .as_array_mut()
            .ok_or("work intents")?
            .push(json!({
                "id":wake["id"],"channel":"work","payload":"updates.push_notify",
                "created_at":self.window.timestamp(&wake["created_at"]).await?
            }));
        effects.commands.push("update_push");
        effects.notify.push(event("update_available", count));
        effects.notify.push(event("work", "updates.push_notify"));
        Ok(())
    }
}

fn utc(value: &Value) -> Result<Option<String>, BoxError> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(
        value
            .as_str()
            .ok_or("timestamp")?
            .parse::<jiff::Timestamp>()?
            .to_string(),
    ))
}
