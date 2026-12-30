//! System status, backup jobs and configuration. All command effects are
//! derived from fixture inputs and compared with the complete table images.
use super::{admin, check, rows, BoxError, Client, Effects, SEEDS};
use serde_json::{json, Value};
use std::collections::BTreeMap;

use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext};
use setjoin_platform::system::ReleaseStatusPaths;

// Keep the real adapter and DB lock in the same process. Provide the status
// file through a trusted request extension without mutating shared env vars.
struct VersionRoute<R> {
    inner: R,
    _dir: tempfile::TempDir,
    paths: ReleaseStatusPaths,
}

impl<R: Intercept> Intercept for VersionRoute<R> {
    fn requires_session(&self, req: &hyper::Request<Body>) -> bool {
        self.inner.requires_session(req)
    }
    fn matches(&self, req: &hyper::Request<Body>) -> bool {
        self.inner.matches(req)
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        self.inner.admits_member(headers, scheme)
    }
    fn handle(
        &self,
        mut req: hyper::Request<Body>,
        ctx: RequestContext,
    ) -> BoxFuture<hyper::Response<Body>> {
        req.extensions_mut().insert(self.paths.clone());
        self.inner.handle(req, ctx)
    }
}

pub(super) fn version_route(
    inner: impl Intercept,
    label: &str,
) -> Result<impl Intercept, BoxError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("release-status.json");
    let channel = dir.path().join("channel");
    std::fs::write(&channel, "community\n")?;
    if matches!(label, "staged" | "stale" | "denied") {
        let expires = if label == "stale" {
            "2000-02-01T00:00:00Z"
        } else {
            "9999-02-01T00:00:00Z"
        };
        let state = serde_json::json!({"runningVersion":setjoin_schema::BUILD_VERSION,"stagedVersion":"9999.12.0",
            "stagedManifestSha256":"a".repeat(64),"stagedExpiresAt":expires,
            "advisory":{"channel":"community","latestVersion":"9999.12.0","publishedAt":"2000-01-01T00:00:00Z","expiresAt":expires}});
        std::fs::write(&path, state.to_string())?;
    } else if label == "active" {
        std::fs::write(
            &path,
            serde_json::json!({"runningVersion":setjoin_schema::BUILD_VERSION,"stagedVersion":null,
            "stagedManifestSha256":null,"stagedExpiresAt":null,"advisory":null})
            .to_string(),
        )?;
    }
    Ok(VersionRoute {
        inner,
        _dir: dir,
        paths: ReleaseStatusPaths {
            status: path,
            channel,
        },
    })
}

pub(super) struct State {
    pub(super) config: BTreeMap<String, Value>,
    backups: BTreeMap<i64, Value>,
    order: Vec<String>,
}

impl State {
    pub(super) async fn load(db: &Client) -> Result<Self, BoxError> {
        let mut config = BTreeMap::new();
        let mut order = vec![];
        for c in rows(
            db,
            "SELECT to_jsonb(c)::text FROM system_config c ORDER BY key",
        )
        .await?
        {
            order.push(c["key"].as_str().ok_or("key")?.to_owned());
            config.insert(c["key"].as_str().ok_or("key")?.into(), c);
        }
        let mut backups = BTreeMap::new();
        for b in rows(
            db,
            "SELECT to_jsonb(b)::text FROM backup_runs b ORDER BY id",
        )
        .await?
        {
            backups.insert(b["id"].as_i64().ok_or("run id")?, b);
        }
        Ok(Self {
            config,
            backups,
            order,
        })
    }
    pub(super) fn json(&self) -> Value {
        json!({"backup_runs":self.backups,"system_config":self.config})
    }
    pub(super) async fn put(
        &mut self,
        win: &admin::Window<'_>,
        key: &str,
        value: Value,
        description: Value,
        encrypted: Option<bool>,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let row = win
            .db
            .query_one(
                "SELECT to_jsonb(updated_at)::text FROM system_config WHERE key=$1",
                &[&key],
            )
            .await?;
        let timestamp = win
            .timestamp(&serde_json::from_str(&row.get::<_, String>(0))?)
            .await?;
        let old = self.config.get(key);
        let encrypt = encrypted.unwrap_or_else(|| old.is_some_and(|c| c["encrypted"] == true));
        effects.notify.push(json!({"channel":"config_changed","payload":{"key":key,"operation":if old.is_some(){"update"}else{"insert"},"encrypted":encrypt}}));
        let new = json!({"key":key,"value":value,"description":old.map_or(description,|c|c["description"].clone()),"encrypted":encrypt,"updated_at":timestamp,"updated_by":old.map(|c|&c["updated_by"])});
        self.config.insert(key.to_owned(), new);
        Ok(())
    }

    fn project(key: &str, row: &Value, export: bool) -> Value {
        let secret = row["encrypted"] == true || key.ends_with("_enc") || key == "assist.api_key";
        let value = if secret {
            json!("[ENCRYPTED]")
        } else {
            row["value"].clone()
        };
        if export {
            json!({"key":key,"value":value,"description":row["description"].as_str().unwrap_or("")})
        } else {
            json!({"key":key,"value":value,"encrypted":row["encrypted"]})
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn verify(
        &mut self,
        action: &str,
        label: &str,
        path: &str,
        key: &str,
        scope: Option<i64>,
        win: &admin::Window<'_>,
        reply: &admin::Reply,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let problem = |code, detail: &str| reply.problem(&check::problem(code, "", detail));
        if label == "ignored-query" {
            return problem(400, "invalid URL encoding");
        }
        if matches!(label, "denied" | "scoped") {
            effects.admission_denied(
                path,
                match action {
                    "backup-enqueue" | "backup-delete" => "backup.write",
                    "config-import" | "config-set" => "system.config",
                    _ => super::SYSTEM_CONSOLE,
                },
                scope,
            );
            return problem(403, "Forbidden");
        }
        if label == "db-failure" {
            return problem(
                500,
                match action {
                    "backup-enqueue" => "failed to enqueue backup",
                    "backup-list" => "failed to list backups",
                    _ => "database error",
                },
            );
        }
        match action {
            "version" => {
                let mut expected = json!({"version":setjoin_schema::BUILD_VERSION,"stagedVersion":null,
                    "advisory":{"status":"unknown","latestVersion":null,"publishedAt":null,"expiresAt":null}});
                if matches!(label, "staged" | "stale") {
                    let expired = label == "stale";
                    expected["advisory"] = json!({
                        "status": if expired {"stale"} else {"update_available"},
                        "latestVersion":"9999.12.0", "publishedAt":"2000-01-01T00:00:00Z",
                        "expiresAt": if expired {"2000-02-01T00:00:00Z"} else {"9999-02-01T00:00:00Z"}
                    });
                    if !expired {
                        expected["stagedVersion"] = json!("9999.12.0");
                    }
                }
                reply.expect(200, &expected)
            }
            "schema-version" => {
                let all = setjoin_schema::MIGRATIONS;
                let expected = all.last().ok_or("migration set")?.0;
                let installed = all.len() - usize::from(label == "pending");
                let current = all[..installed].last().map_or(0, |m| m.0);
                let pending: Vec<_> = all.iter().filter(|m| m.0 > current).map(|m| m.1).collect();
                reply.expect(200,&json!({"current":current,"expected":expected,"pending":pending,"up_to_date":current==expected}))
            }
            "health" | "status" => {
                let value = reply.json()?;
                let number = |field: &str| {
                    value[field].as_u64().ok_or_else(|| {
                        format!("invalid {field} in status HTTP {}: {value}", reply.status)
                    })
                };
                let uptime = number("uptime_sec")?;
                let tasks = number("goroutines")?;
                let mb = number("memory_mb")?;
                let started = value["started_at"].as_str().ok_or("started_at")?;
                let good:bool=win.db.query_one("SELECT abs(extract(epoch FROM clock_timestamp()-$1::text::timestamptz)-$2::bigint)<5",&[&started,&(uptime as i64)]).await?.get(0);
                if tasks == 0 || !good {
                    return Err("invalid platform process metrics".into());
                }
                reply.expect(200,&json!({"status":"running","pid":std::process::id(),"started_at":started,"uptime_sec":uptime,"memory_mb":mb,"goroutines":tasks}))
            }
            "backup-list" => {
                let runs:Vec<_>=SEEDS.iter().rev().filter(|_|label!="empty").map(|&(id,status,created)|json!({
 "id":id,"status":status,"blob_count":id,"blob_total_size":id*10,"config_size":null,
 "manifest_timestamp":(status=="completed").then_some("20261001T100000Z"),"blobs_copied":1,"blobs_skipped":2,
 "started_at":created,"completed_at":(status=="completed").then_some(created),"created_at":created
 })).collect();
                reply.expect(200, &json!(runs))
            }
            "backup-download" => problem(501, "download not yet implemented"),
            "backup-delete" => problem(501, "delete not yet implemented"),
            "backup-enqueue" if label == "bad-body" => problem(400, "invalid JSON"),
            "backup-enqueue" => {
                let run = reply.json()?["run_id"]
                    .as_i64()
                    .filter(|n| *n > 0 && !self.backups.contains_key(n))
                    .ok_or("backup run id")?;
                let row = win
                    .db
                    .query_one(
                        "SELECT to_jsonb(created_at)::text FROM backup_runs WHERE id=$1",
                        &[&run],
                    )
                    .await?;
                let created = win
                    .timestamp(&serde_json::from_str(&row.get::<_, String>(0))?)
                    .await?;
                self.backups.insert(run,json!({"id":run,"status":"pending","blob_count":null,"blob_total_size":null,"config_size":null,"manifest_timestamp":null,"blobs_copied":null,"blobs_skipped":null,"started_at":null,"completed_at":null,"created_at":created,"error_log":[],"retention_policy":null}));
                effects
                    .notify
                    .push(json!({"channel":"backup_run","payload":run.to_string()}));
                reply.expect(202, &json!({"run_id":run,"status":"enqueued"}))
            }
            "config-list" | "config-export" => {
                let export = action == "config-export";
                let values: Vec<_> = self
                    .order
                    .iter()
                    .map(|k| (k, &self.config[k]))
                    .filter(|(k, _)| {
                        export
                            || match label {
                                "success" => k.starts_with("plat1."),
                                "like" => k.starts_with("plat1.s"),
                                "none" => false,
                                _ => true,
                            }
                    })
                    .map(|(k, v)| Self::project(k, v, export))
                    .collect();
                if export {
                    reply.with_headers(
                        200,
                        &json!(values),
                        &[(
                            "content-disposition",
                            "attachment; filename=mailserver-config.json",
                        )],
                    )
                } else {
                    reply.expect(200, &json!(values))
                }
            }
            "config-get" => match self.config.get(key) {
                Some(row) => reply.expect(200, &Self::project(key, row, false)),
                None => problem(404, "config key not found"),
            },
            "config-set" => {
                let value = match label {
                    "not-writable" => return problem(403, "config key is not writable via API"),
                    "bad-bool" | "no-bool" => {
                        return problem(400, "config value must be a boolean: 1, true, 0 or false")
                    }
                    "bad-json" | "array-body" | "typed-encrypted" | "folded" | "null-value"
                    | "no-value" | "unknown" | "duplicate" | "missing-required"
                    | "out-of-range" => return problem(400, "invalid JSON"),
                    "oversize" => return problem(413, "config payload too large"),
                    "encrypted" => json!("x"),
                    "bool-upper" => json!("TRUE"),
                    "bool-json" => json!(false),
                    "large" => json!(9007199254740993_i64),
                    _ => json!(30),
                };
                self.put(
                    win,
                    key,
                    value,
                    Value::Null,
                    Some(label == "encrypted"),
                    effects,
                )
                .await?;
                reply.empty(204)
            }
            "config-import" => {
                let (imported, skipped) = match label {
                    "success" | "repeat" => {
                        self.put(
                            win,
                            "deleted_items_purge_days",
                            json!(30),
                            json!("d1"),
                            None,
                            effects,
                        )
                        .await?;
                        self.put(
                            win,
                            "spam_purge_days",
                            json!("abc"),
                            Value::Null,
                            None,
                            effects,
                        )
                        .await?;
                        (2, 1)
                    }
                    "exported" => {
                        self.put(
                            win,
                            "deleted_items_purge_days",
                            json!(9007199254740993i64),
                            json!("d1"),
                            None,
                            effects,
                        )
                        .await?;
                        self.put(
                            win,
                            "spam_purge_days",
                            json!("007"),
                            json!("literal"),
                            None,
                            effects,
                        )
                        .await?;
                        (2, 2)
                    }
                    "wrong-format" => return problem(400, "unknown config import format"),
                    "description-null" => {
                        self.put(win, "spam_purge_days", json!(7), Value::Null, None, effects)
                            .await?;
                        (1, 0)
                    }
                    "redacted" => (0, 1),
                    "empty-array" => (0, 0),
                    "disallowed" => return problem(403, "config key is not writable via API"),
                    "too-many" => return problem(413, "too many config items"),
                    "oversize" => return problem(413, "config payload too large"),
                    _ => return problem(400, "invalid JSON"),
                };
                reply.expect(200, &json!({"imported":imported,"skipped":skipped}))
            }
            _ => Err(format!("unknown action {action}").into()),
        }
    }
}
