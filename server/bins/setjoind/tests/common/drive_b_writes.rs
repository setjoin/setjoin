//! Expected branch resolution, quota, content, grant and launch transactions.
use super::*;

impl VersionRequest<'_> {
    pub(super) fn create_branch(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        let (space, node, version, user) = (
            self.seed.space,
            self.seed.node,
            self.seed.version,
            self.owner(),
        );
        let branch = new_id(&e.wanted, e.actual, "branches")?;
        let row = one(e.actual, "branches", |r| r["id"] == branch)?;
        let at = e.window.time(row, "created_at")?;
        push(
            &mut e.wanted,
            "branches",
            json!({"id":branch,"file_node_id":node,"space_id":space,"name":"Review","head_version_id":version,"forked_from_version_id":version,"status":"open","auto_created":false,"conflict_source_branch_id":null,"conflict_base_omitted":null,"created_by":user,"resolved_by":null,"resolved_at":null,"created_at":at}),
        )?;
        e.audit(
            space,
            user,
            "branch.create",
            ("branch", branch),
            Value::Null,
            json!({"name":"Review","fileNodeId":node,"fromVersionId":version}),
        )?;
        e.change(space, node, "update")?;
        Ok(json!({"branchId":branch}))
    }
    pub(super) fn update(&self, e: &mut Effects<'_>) -> Result<(), BoxError> {
        let (space, node, version, user) = (
            self.seed.space,
            self.seed.node,
            self.seed.version,
            self.owner(),
        );
        match self.route {
            "patch_branch" => {
                let branch = e.wanted["branches"][0]["id"]
                    .as_i64()
                    .ok_or("missing branch")?;
                let (action, before, after) = if self.case == "status" {
                    (
                        "branch.review",
                        json!({"status":"open"}),
                        json!({"status":"review"}),
                    )
                } else {
                    ("branch.rename", Value::Null, json!({"name":"Renamed"}))
                };
                patch(&mut e.wanted["branches"][0], after.clone())?;
                e.audit(space, user, action, ("branch", branch), before, after)?;
            }
            "set_label" | "remove_label" => {
                let action = if self.route == "set_label" {
                    if self.attempt == 1 {
                        return Ok(());
                    }
                    let row = one(e.actual, "labels", |r| r["version_id"] == version)?;
                    let at = e.window.time(row, "created_at")?;
                    push(
                        &mut e.wanted,
                        "labels",
                        json!({"version_id":version,"label":"Approved","created_by":user,"created_at":at}),
                    )?;
                    "label.set"
                } else {
                    let i = id(&e.wanted, "labels", "version_id", version)?;
                    e.wanted["labels"].as_array_mut().unwrap().remove(i);
                    "label.remove"
                };
                e.audit(
                    space,
                    user,
                    action,
                    ("version", version),
                    Value::Null,
                    json!({"label":"Approved"}),
                )?;
            }
            "purge_restore" => {
                patch(
                    &mut e.wanted["nodes"][0],
                    json!({"purged_at":null,"purged_by":null,"deleted_at":null}),
                )?;
                e.audit(
                    space,
                    user,
                    "trash.adminRestore",
                    ("node", node),
                    Value::Null,
                    json!({"name":"proposal.docx"}),
                )?;
                return e.change(space, node, "restore");
            }
            _ => return Err("unmapped Drive metadata update".into()),
        }
        e.change(space, node, "update")
    }
    pub(super) fn alarm(&self, e: &mut Effects<'_>) -> Result<Expected, BoxError> {
        if self.route == "create_alarm" {
            let alarm = new_id(&e.wanted, e.actual, "alarms")?;
            let row = one(e.actual, "alarms", |r| r["id"] == alarm)?;
            let at = e.window.time(row, "created_at")?;
            let space = (self.case != "global").then_some(self.seed.space);
            push(
                &mut e.wanted,
                "alarms",
                json!({"id":alarm,"space_id":space,"action_pattern":"branch.*","threshold":5,"window_minutes":10,"enabled":true,"created_by":self.owner(),"created_at":at}),
            )?;
            return Ok((201, json!({"id":alarm})));
        }
        if self.route == "delete_alarm" {
            e.wanted["alarms"].as_array_mut().unwrap().remove(0);
        } else if self.case == "enabled" {
            e.wanted["alarms"][0]["enabled"] = json!(false);
        } else {
            e.wanted["alarms"][0]["threshold"] = json!(7);
        }
        Ok((204, Value::Null))
    }
    pub(super) fn resolve(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        let (space, node, version, user) = (
            self.seed.space,
            self.seed.node,
            self.seed.version,
            self.owner(),
        );
        let branch = e.wanted["branches"][0]["id"]
            .as_i64()
            .ok_or("missing seeded branch")?;
        let row = one(e.actual, "branches", |r| r["id"] == branch)?;
        let at = e.window.time(row, "resolved_at")?;
        let verb = match self.case {
            "ff" | "adopt" | "keep_both" => self.case,
            _ => "discard",
        };
        let mut head = version;
        let mut new_node = None;
        if verb == "keep_both" {
            let target = new_id(&e.wanted, e.actual, "nodes")?;
            new_node = Some(target);
            let name = "proposal — Fixture branch.docx";
            push(
                &mut e.wanted,
                "nodes",
                json!({"id":target,"space_id":space,"parent_id":null,"kind":"file","name":name,"deleted_at":null,"created_by":user,"created_at":at,"purged_at":null,"purged_by":null}),
            )?;
            push(
                &mut e.wanted,
                "closure",
                json!({"space_id":space,"ancestor_id":target,"descendant_id":target,"depth":0}),
            )?;
            push(
                &mut e.wanted,
                "files",
                json!({"node_id":target,"space_id":space,"head_version_id":null,"size_bytes":10,"content_type":"application/octet-stream"}),
            )?;
            self.append_version(e, target, &at)?;
            e.audit_with_notes(
                space,
                user,
                "node.create",
                ("node", target),
                (
                    Value::Null,
                    json!({"name":name,"kind":"file","parentId":null}),
                ),
                json!("keep-both"),
            )?;
            e.change(space, target, "create")?;
        } else if verb == "adopt" {
            head = self.append_version(e, node, &at)?;
        }
        patch(
            &mut e.wanted["branches"][0],
            json!({"status":if verb=="discard"{"discarded"}else{"merged"},"resolved_by":user,"resolved_at":at}),
        )?;
        e.audit(
            space,
            user,
            if verb == "discard" {
                "branch.discard"
            } else {
                "branch.merge"
            },
            ("branch", branch),
            Value::Null,
            json!({"verb":verb,"name":"Fixture branch"}),
        )?;
        e.change(space, node, "update")?;
        Ok(json!({"verb":verb,"headVersionId":head,"newNodeId":new_node}))
    }
    fn automatic_branch(
        &self,
        e: &mut Effects<'_>,
        version: i64,
        at: &Value,
    ) -> Result<i64, BoxError> {
        let node = self.seed.node;
        let space = self.seed.space;
        let owner = self.owner();
        let original = one(&e.wanted, "branches", |b| b["name"] == "Checked out")?["id"]
            .as_i64()
            .ok_or("missing source ref")?;
        let branch = new_id(&e.wanted, e.actual, "branches")?;
        let name = format!("web {}", &utc(at)?[..10]);
        push(
            &mut e.wanted,
            "branches",
            json!({
                "id":branch, "file_node_id":node, "space_id":space,
                "name":name, "head_version_id":version, "forked_from_version_id":self.seed.version,
                "status":"open", "auto_created":true, "created_by":owner,
                "resolved_by":null, "resolved_at":null, "created_at":at,
                "conflict_source_branch_id":original, "conflict_base_omitted":false,
            }),
        )?;
        e.audit_with_notes(
            space,
            owner,
            "branch.create",
            ("branch", branch),
            (
                Value::Null,
                json!({"name":name,"fileNodeId":node,"auto":true}),
            ),
            json!("auto"),
        )?;
        Ok(branch)
    }

    fn append_version(&self, e: &mut Effects<'_>, node: i64, at: &Value) -> Result<i64, BoxError> {
        let space = self.seed.space;
        let owner = self.owner();
        let version = new_id(&e.wanted, e.actual, "versions")?;
        let file = id(&e.wanted, "files", "node_id", node)?;
        let base = e.wanted["files"][file]["head_version_id"].clone();
        let merge = self.route == "resolve_branch";
        let put = self.route == "put_version";
        let content = if self.case == "scope_copy" {
            SHA.to_owned()
        } else {
            if put { "b" } else { "a" }.repeat(64)
        };
        let branch = if self.case == "branch_retry" {
            Some(self.automatic_branch(e, version, at)?)
        } else {
            None
        };
        let device = merge.then_some("resolve");
        let note = merge.then_some(if self.case == "adopt" {
            "merge: Fixture branch"
        } else {
            "kept both: Fixture branch"
        });
        let source = merge.then_some(self.seed.version);
        let mime = (!put).then_some("application/octet-stream");
        push(
            &mut e.wanted,
            "versions",
            json!({"id":version,"file_node_id":node,"space_id":space,"parent_version_id":base,"conflict_of":branch.map(|_|self.seed.version),"content_sha256":content,"size_bytes":10,"chunk_size":4194304,"content_type":mime,"author_user_id":owner,"device_label":device,"note":note,"preview_sha256":null,"preview_status":"none","created_at":at,"merged_from_version_id":source,"branch_id":branch,"delete_protected":false,"delete_protected_by":null,"delete_protected_at":null}),
        )?;
        let mut link = one(&e.wanted, "version_chunks", |r| {
            r["version_id"] == self.seed.version
        })?
        .clone();
        assert_eq!(link["chunk_sha256"], SHA);
        link["version_id"] = json!(version);
        if self.case == "scope_copy" {
            let scope = format!("s{space}");
            assert_eq!(link["scope_key"], "g");
            link["scope_key"] = json!(scope);
            let chunk = one(e.actual, "chunks", |r| r["scope_key"] == scope)?;
            let until = e.window.expires(chunk, "retain_until", at, 30 * 86400)?;
            push(
                &mut e.wanted,
                "chunks",
                json!({
                    "scope_key":scope,"sha256":SHA,"size_bytes":10,"ref_count":1,
                    "storage_ref":format!("drive/{scope}/{SHA}"),"created_at":at,
                    "retain_until":until,"worm_applied_until":until,"worm_pending":false
                }),
            )?;
        } else {
            let chunk = &mut e.wanted["chunks"][0];
            chunk["ref_count"] = json!(chunk["ref_count"].as_i64().unwrap() + 1);
        }
        push(&mut e.wanted, "version_chunks", link)?;
        if branch.is_none() {
            e.wanted["files"][file]["head_version_id"] = json!(version);
        }
        let current = e.wanted["spaces"][0]["used_bytes"]
            .as_i64()
            .ok_or("missing quota")?;
        e.wanted["spaces"][0]["used_bytes"] = json!(current + 10);
        if !merge {
            e.wanted["claims"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["sha256"] != SHA || r["scope_key"] != chunk_scope(self));
            e.audit(
                space,
                owner,
                "version.create",
                ("version", version),
                Value::Null,
                json!({"fileNodeId":node,"sha256":content,"size":10,"conflict":branch.is_some(),"branchId":branch}),
            )?;
            e.change(space, node, "update")?;
        }
        Ok(version)
    }
    pub(super) fn save_version(
        &self,
        e: &mut Effects<'_>,
        calls: &[Value],
    ) -> Result<Value, BoxError> {
        // An omitted restore base snapshots the latest head on each call.
        let already_saved = (self.route == "put_version"
            && (self.attempt == 1 || self.case == "stale"))
            || (matches!(self.case, "base_retry" | "scope_copy") && self.attempt == 1);
        let mut pending = false;
        let version = if already_saved {
            if self.case == "worm_replay" {
                assert!(calls.is_empty(), "a replay must not apply the new manifest");
            }
            let digest = match (self.route, self.case) {
                ("put_version", _) => "b".repeat(64),
                (_, "scope_copy") => SHA.to_owned(),
                _ => "a".repeat(64),
            };
            let previous = one(&e.wanted, "versions", |r| {
                r["content_sha256"] == digest && r["parent_version_id"] == self.seed.version
            })?;
            previous["id"].as_i64().unwrap()
        } else {
            let version = new_id(&e.wanted, e.actual, "versions")?;
            let row = one(e.actual, "versions", |r| r["id"] == version)?;
            let at = e.window.time(row, "created_at")?;
            self.append_version(e, self.seed.node, &at)?;
            if self.case.starts_with("worm_") {
                let period = 30 * 86400;
                let scope = chunk_scope(self);
                let until = if self.case == "worm_lookup" {
                    assert!(
                        calls.is_empty(),
                        "no storage call without a verified lookup"
                    );
                    Value::Null
                } else {
                    assert_eq!(calls.len(), 1);
                    let until = e.window.deadline(&calls[0], "until", period)?;
                    check::same(
                        "object retention",
                        &json!({"method":"PUT","path":format!("/mailblobs/drive/{scope}/{SHA}"),"query":"retention=","mode":"GOVERNANCE","until":until,"signatureValid":true}),
                        &calls[0],
                    )?;
                    until
                };
                let chunk = one(e.actual, "chunks", |r| r["scope_key"] == scope)?;
                let retained = e.window.expires(chunk, "retain_until", &at, period)?;
                pending = !matches!(self.case, "worm_success" | "worm_replay");
                let applied = if pending {
                    Value::Null
                } else {
                    let stamp = e.window.deadline(chunk, "worm_applied_until", period)?;
                    let raw = until.as_str().unwrap().parse::<jiff::Timestamp>()?;
                    let stored = stamp.as_str().unwrap().parse::<jiff::Timestamp>()?;
                    assert!(
                        (stored.as_nanosecond() - raw.as_nanosecond()).abs() <= 500,
                        "Postgres should round the storage timestamp to microseconds"
                    );
                    stamp
                };
                patch(
                    &mut e.wanted["chunks"][0],
                    json!({"retain_until":retained,"worm_applied_until":applied,"worm_pending":pending}),
                )?;
            }
            version
        };
        if self.case == "branch_retry" {
            let branch = one(&e.wanted, "branches", |b| b["auto_created"] == true)?;
            return Ok(json!({
                "versionId":version, "conflict":true, "branchId":branch["id"],
                "headVersionId":self.seed.version, "wormPending":false, "replayed":already_saved,
            }));
        }
        Ok(
            json!({"versionId":version,"conflict":false,"branchId":null,"headVersionId":version,"wormPending":pending,"replayed":already_saved}),
        )
    }
    pub(super) fn consume(&self, e: &mut Effects<'_>) -> Result<(), BoxError> {
        let row = one(e.actual, "grants", |r| r["grantee"] == self.owner())?;
        let at = e.window.time(row, "consumed_at")?;
        let grant = e.wanted["grants"][0]["id"].clone();
        e.wanted["grants"][0]["consumed_at"] = at;
        e.audit(
            self.seed.space,
            self.owner(),
            "export.download",
            ("version", self.seed.version),
            Value::Null,
            json!({"grant_id":grant}),
        )
    }
    pub(super) fn export(
        &self,
        e: &mut Effects<'_>,
        data: &Value,
        issued: &mut HashSet<String>,
    ) -> Result<Value, BoxError> {
        let grant = new_id(&e.wanted, e.actual, "grants")?;
        let row = one(e.actual, "grants", |r| r["id"] == grant)?;
        let at = e.window.time(row, "created_at")?;
        let expires = e.window.expires(row, "expires_at", &at, 3600)?;
        let hash = token_digest(&data["token"], issued)?;
        let owner = self.owner();
        push(
            &mut e.wanted,
            "grants",
            json!({"id":grant,"version_id":self.seed.version,"space_id":self.seed.space,"grantee":owner,"action":"download","token_hash":hash,"approval_id":null,"minted_by":owner,"created_at":at,"expires_at":expires,"consumed_at":null,"revoked_at":null,"revoked_reason":null}),
        )?;
        e.audit(
            self.seed.space,
            owner,
            "export.request",
            ("version", self.seed.version),
            Value::Null,
            json!({"action":"download","granted":true}),
        )?;
        Ok(json!({"status":"granted","grantId":grant,"token":data["token"]}))
    }
    pub(super) fn office(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        let (space, node, version, owner) = (
            self.seed.space,
            self.seed.node,
            self.seed.version,
            self.owner(),
        );
        if self.route == "office_local_open" {
            e.audit(
                space,
                owner,
                "office.local_open",
                ("file", node),
                Value::Null,
                json!({"appId":"libreoffice","deviceId":"drive3-device","baseVersionId":version}),
            )?;
            return Ok(json!({"accepted":true,"baseVersionId":version}));
        }
        let launch = &self.seed.launch["launchId"];
        let session = &self.seed.launch["sessionId"];
        if self.attempt == 0 {
            let row = one(e.actual, "launches", |r| &r["id"] == launch)?;
            let at = e.window.time(row, "revoked_at")?;
            patch(
                &mut e.wanted["launches"][0],
                json!({"revoked_at":at,"revocation_generation":2}),
            )?;
            patch(
                &mut e.wanted["sessions"][0],
                json!({"fence_generation":2,"status":"revoked","terminal_reason":"launch revoked","updated_at":at}),
            )?;
            e.audit(
                space,
                owner,
                "office.revoke",
                ("file", node),
                Value::Null,
                json!({"launchId":launch,"sessionId":session}),
            )?;
            e.change(space, node, "update")?;
        }
        Ok(json!({"revoked":true,"launchId":launch}))
    }
    pub(super) fn launch(
        &self,
        e: &mut Effects<'_>,
        data: Option<&Value>,
        issued: &mut HashSet<String>,
    ) -> Result<Value, BoxError> {
        let (space, node, version, owner) = (
            self.seed.space,
            self.seed.node,
            self.seed.version,
            self.owner(),
        );
        let cohort = format!("file-{node}");
        if self.attempt == 0 {
            let session = one(e.actual, "sessions", |r| r["cohort_key"] == cohort)?;
            let key = uuid(&session["id"])?;
            assert!(rows(&e.wanted, "sessions")?.iter().all(|s| s["id"] != key));
            let at = e.window.time(session, "created_at")?;
            let expires = e.window.expires(session, "lease_expires_at", &at, 28800)?;
            push(
                &mut e.wanted,
                "sessions",
                json!({"id":key,"space_id":space,"file_node_id":node,"branch_id":null,"base_version_id":version,"provider_id":"office1","cohort_key":cohort,"fence_generation":1,"lock_epoch":1,"status":"active","terminal_reason":null,"lease_expires_at":expires,"created_at":at,"updated_at":at}),
            )?;
        }
        let session = one(&e.wanted, "sessions", |r| r["cohort_key"] == cohort)?;
        let key = session["id"].clone();
        let expires = session["lease_expires_at"].clone();
        let old = rows(&e.wanted, "launches")?;
        let launch = one(e.actual, "launches", |r| {
            old.iter().all(|p| p["id"] != r["id"])
        })?;
        let launch_id = uuid(&launch["id"])?;
        let at = e.window.time(launch, "created_at")?;
        if self.attempt == 0 {
            check::same(
                "session and launch in one commit",
                &session["created_at"],
                &at,
            )?;
        }
        let hash = if let Some(data) = data {
            token_digest(&data["accessToken"], issued)?
        } else {
            // URL validation runs after commit. The rejected response cannot reveal the new value.
            let hash = launch["token_hash"]
                .as_str()
                .ok_or("missing launch digest")?;
            assert!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert!(old.iter().all(|r| r["token_hash"] != hash));
            hash.to_owned()
        };
        push(
            &mut e.wanted,
            "launches",
            json!({"id":launch_id,"session_id":key,"space_id":space,"file_node_id":node,"actor_user_id":owner,"device_id":"drive3-device","action":"edit_online","token_hash":hash,"fence_generation":1,"revocation_generation":1,"provenance_confidence":"actor","expires_at":expires,"revoked_at":null,"created_at":at}),
        )?;
        e.audit(
            space,
            owner,
            "office.launch",
            ("file", node),
            Value::Null,
            json!({"launchId":launch_id,"sessionId":key,"providerId":"office1","baseVersionId":version}),
        )?;
        e.change(space, node, "update")?;
        let Some(data) = data else {
            return Ok(Value::Null);
        };
        let wopi = format!("https://setjoin.test/api/office/wopi/files/{node}");
        let query =
            format!("WOPISrc=https%3A%2F%2Fsetjoin.test%2Fapi%2Foffice%2Fwopi%2Ffiles%2F{node}");
        let editor = if self.case == "editor_query" {
            format!("https://editor.test/launch?=x&{query}&a=1&a=2&empty=&plus=+&tilde=~#fragment")
        } else {
            format!("https://editor.test/launch?{query}")
        };
        Ok(
            json!({"launchId":launch_id,"sessionId":key,"fenceGeneration":1,"expiresAt":expires,"editorUrl":editor,"testTransport":false,"accessToken":data["accessToken"],"wopiSrc":wopi}),
        )
    }
}
fn chunk_scope(request: &VersionRequest<'_>) -> String {
    if request.case.starts_with("worm_") || request.case == "scope_copy" {
        format!("s{}", request.seed.space)
    } else {
        "g".into()
    }
}
fn token_digest(value: &Value, issued: &mut HashSet<String>) -> Result<String, BoxError> {
    let token = value.as_str().ok_or("missing minted token")?;
    let raw = B64.decode(token)?;
    assert!(raw.len() == 32 && B64.encode(raw) == token);
    let digest = format!("{:x}", Sha256::digest(token.as_bytes()));
    assert!(issued.insert(digest.clone()), "reissued a previous token");
    Ok(digest)
}
