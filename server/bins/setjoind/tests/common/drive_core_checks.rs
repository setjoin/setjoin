//! Expected core Drive transactions and their public projections.
use super::*;
use crate::drive_effects::problem;
use sha2::{Digest, Sha256};

pub(super) struct Core<'a> {
    pub owner: i64,
    pub foreign: i64,
    pub space: i64,
    pub foreign_space: i64,
    pub node: i64,
    pub version: i64,
    pub destination: i64,
    pub route: &'a str,
    pub case: &'a str,
    pub email: &'a str,
    pub path: &'a str,
}
type Reply = (u16, Value);
fn capabilities(sorted: bool) -> Vec<&'static str> {
    let mut list = vec![
        "traverse",
        "list_children",
        "read_metadata",
        "preview",
        "download",
        "create_child",
        "modify_content",
        "rename",
        "move",
        "delete",
        "manage_acl",
        "view_audit",
    ];
    if sorted {
        list.sort_unstable();
    }
    list
}
impl Core<'_> {
    fn actor(&self) -> i64 {
        if matches!(
            self.case,
            "foreign" | "revoked-audit-state" | "second-account"
        ) {
            self.foreign
        } else {
            self.owner
        }
    }
    fn failure(&self, attempt: usize) -> Option<Reply> {
        let path = self.path;
        let bad = |status, detail| problem(status, path, detail, "", "");
        let bare = |status, detail| problem(status, "", detail, "", "");
        let missing = || problem(404, path, "notFound", "not-found", "BZ139");
        Some(match (self.route, self.case) {
            ("list_spaces", "invalid" | "foreign")
            | ("nodes_meta" | "revoke_member", "foreign") => return None,
            ("create_space", "foreign") => bad(400, "invalid JSON"),
            (_, "move-failure-state") => missing(),
            ("list_members" | "tree", "foreign") => bad(404, "space not found"),
            ("head_chunk", "foreign") => bare(404, "chunk not found"),
            ("preview", "foreign") => bare(404, "version not found"),
            (_, "foreign" | "outsider") => missing(),
            ("revoke_member" | "trash_node" | "restore_node" | "destroy_node", "repeat-state")
                if attempt == 1 =>
            {
                missing()
            }
            ("create_node", "repeat-state") if attempt == 1 => {
                problem(409, path, "conflict", "name-unavailable", "BZ260")
            }
            (_, "quota-state" | "folder-state") => {
                problem(403, path, "forbidden", "forbidden", "BZ140")
            }
            (_, "rate-state") => problem(
                429,
                path,
                "too many name or placement changes; retry later",
                "mutation-rate-limited",
                "",
            ),
            (_, "admin-denied-state") => {
                let mut r = bad(403, "drive.view required");
                r.1["type"] = json!("https://setjoin.com/errors/forbidden");
                r
            }
            (_, "resync-state") => problem(
                409,
                path,
                "client must resync (since is older than the retained journal)",
                "cannot-calculate-changes",
                "",
            ),
            (_, "stale-epoch-state") => bad(409, "conflict"),
            (_, "commit-after-state" | "commit-before-state") => {
                bare(503, "commit outcome unknown")
            }
            (_, "worker-query-failure-state" | "worker-row-failure-state") => {
                bare(500, "database error")
            }
            (
                _,
                "query-failure-state"
                | "permission-failure-state"
                | "request-failure-state"
                | "audit-failure-state"
                | "overflow-state"
                | "register-failure-state",
            ) => bad(500, "request failed"),
            (_, "storage-init-denied-state" | "storage-copy-denied-state") => {
                bare(500, "upload failed")
            }
            (_, "missing-store-state") => bare(503, "storage unavailable"),
            (_, "pending-state") => problem(
                404,
                path,
                "preview rendition not ready (status=pending)",
                "preview-not-ready",
                "",
            ),
            (_, "bad-range-state") => bare(416, "invalid or multipart Range"),
            (_, "oversize-state") => bare(413, "chunk exceeds the 4 MiB limit"),
            (_, "empty-state") => bare(422, "chunk size must be 1..4194304 bytes"),
            (_, "mismatch-state") => bare(400, "sha256 mismatch"),
            ("head_chunk" | "put_chunk", "invalid") => bare(400, "invalid sha256"),
            ("head_chunk" | "put_chunk", "missing-space-state") => {
                bare(400, "space query param is required")
            }
            (_, "bad-binding-state") => {
                bare(400, "target and aclEpoch must be valid decimal integers")
            }
            (_, "missing-space-state") => bad(400, "space is required"),
            ("list_members", "invalid") | (_, "bad-id-state") => bad(400, "invalid space id"),
            ("revoke_member", "invalid") => bad(400, "invalid user id"),
            ("tree", "invalid") => bad(400, "invalid parent id"),
            ("changes", "invalid") => bad(400, "since is required"),
            ("visibility_snapshot", "invalid") => bad(422, "invalid epoch"),
            ("access_invalidations", "invalid") | (_, "bad-max-state") => bad(422, "invalid max"),
            (_, "bad-after-state") => bad(422, "invalid after"),
            (_, "bad-cursor-state") => bad(422, "invalid cursor"),
            ("nodes_meta", "invalid") => problem(
                422,
                path,
                "invalid id in ids list",
                "invalid-arguments",
                "BZ141",
            ),
            ("nodes_meta", "too-many-state") => problem(
                422,
                path,
                "too many ids (max 500)",
                "invalid-arguments",
                "BZ141",
            ),
            ("preview", "invalid") => bad(400, "invalid version id"),
            ("trash_node" | "restore_node" | "destroy_node", "invalid")
            | (_, "encoded-id-state") => bad(400, "invalid node id"),
            (_, "utf8-id-state") => bare(400, "invalid URL encoding"),
            (_, "bad-name-state" | "bad-parent-state") => bad(400, "invalid patch field"),
            (
                "patch_space",
                "bad-retention-state"
                | "bad-worm-state"
                | "bad-vault-state"
                | "bad-quota-state"
                | "bad-classification-state"
                | "empty-patch-state",
            ) => bad(400, "no recognized patch field"),
            (_, "folder-invalid-state") => bad(400, "invalid folder"),
            (_, "invalid" | "locale-state" | "json-trailer-state" | "json-oversize-state") => {
                bad(400, "invalid JSON")
            }
            _ => return None,
        })
    }
    pub(super) fn expected(&self, e: &mut Effects<'_>, attempt: usize) -> Result<Reply, BoxError> {
        let case = self.case;
        let limited = match self.route {
            "restore_node" => true,
            "create_node" => !matches!(
                case,
                "invalid" | "locale-state" | "json-trailer-state" | "json-oversize-state"
            ),
            "patch_node" => matches!(
                case,
                "success"
                    | "foreign"
                    | "repeat-state"
                    | "bad-parent-state"
                    | "bad-name-state"
                    | "move-failure-state"
            ),
            _ => false,
        };
        if limited && case != "rate-state" {
            e.rate(&format!("drive:name-mutation:{}", self.actor()))?;
        }
        if case == "commit-after-state" {
            self.create_space(e, true)?;
        }
        if case == "pending-state" {
            let i = id(&e.wanted, "versions", "id", self.version)?;
            e.wanted["versions"][i]["preview_status"] = json!("pending");
        }
        if let Some(reply) = self.failure(attempt) {
            return Ok(reply);
        }
        let space = self.space;
        let node = self.node;
        Ok(match self.route {
            "list_spaces" => self.list_spaces(e, attempt)?,
            "create_space" => (201, json!({"id":self.create_space(e,false)?})),
            "patch_space" => {
                if attempt == 0 {
                    self.patch_space(e)?;
                }
                (204, Value::Null)
            }
            "list_members" => {
                let member = one(&e.wanted, "members", |r| {
                    r["space_id"] == space && r["user_id"] == self.owner
                })?;
                (
                    200,
                    json!([{"userId":self.owner,"role":"manager","email":self.email,"displayName":"drive2-owner","grantedAt":utc(&member["granted_at"])?}]),
                )
            }
            "grant_member" => {
                self.member(e, true, attempt)?;
                (200, json!({"status":"granted"}))
            }
            "revoke_member" => {
                self.member(e, false, attempt)?;
                (204, Value::Null)
            }
            "tree" => (200, self.tree(&e.wanted)?),
            "nodes_meta" if case == "foreign" => (200, json!([])),
            "nodes_meta" => (200, json!([self.metadata(&e.wanted)?])),
            "visibility_snapshot" => (
                200,
                json!({"epoch":"0","rootCapabilities":capabilities(true),"nodes":[self.metadata(&e.wanted)?],"nextAfter":node.to_string(),"hasMore":false}),
            ),
            "changes" => (
                200,
                json!({"newState":"2","changed":[{"nodeId":"0","op":"space","seq":"1"},{"nodeId":node.to_string(),"op":"create","seq":"2"}],"hasMore":false}),
            ),
            "access_invalidations" => (
                200,
                json!({"cursor":null,"epoch":"0","invalidations":[],"hasMore":false,"fullReconcile":false,"relevant":false}),
            ),
            "create_node" => (201, json!({"id":self.create_node(e)?})),
            "patch_node" | "trash_node" | "restore_node" | "destroy_node" => {
                self.update_node(e)?;
                (204, Value::Null)
            }
            "put_chunk" => {
                self.chunk(e, attempt)?;
                (201, Value::Null)
            }
            "head_chunk" => (200, Value::Null),
            "preview" => {
                if case == "revoked-audit-state" {
                    self.member(e, false, attempt)?;
                }
                if matches!(
                    case,
                    "audited-state" | "repeat-state" | "revoked-audit-state"
                ) && attempt == 0
                {
                    e.audit(
                        space,
                        self.actor(),
                        "preview",
                        ("version", self.version),
                        Value::Null,
                        json!({}),
                    )?;
                }
                (if case == "range-state" { 206 } else { 200 }, Value::Null)
            }
            _ => return Err("unmapped core Drive request".into()),
        })
    }
    fn create_space(&self, e: &mut Effects<'_>, personal: bool) -> Result<i64, BoxError> {
        let actor = self.actor();
        let name = if !personal {
            "Created project"
        } else if actor == self.owner {
            "drive2-owner"
        } else {
            "drive2-foreign"
        };
        let space = new_id(&e.wanted, e.actual, "spaces")?;
        let row = one(e.actual, "spaces", |r| r["id"] == space)?;
        let at = e.window.time(row, "created_at")?;
        push(
            &mut e.wanted,
            "spaces",
            json!({"id":space,"name":name,"is_personal":personal,"classification":"regular","owner_user_id":actor,"retention_days":null,"worm_mode":null,"export_policy":{},"quota_bytes":null,"used_bytes":0,"vault_quota_mb":null,"change_seq":0,"created_at":at,"chat_channel_id":null,"meeting_id":null,"acl_mode":"legacy","acl_protocol_version":1,"acl_irreversible_at":null}),
        )?;
        push(
            &mut e.wanted,
            "members",
            json!({"space_id":space,"user_id":actor,"role":"manager","granted_by":actor,"granted_at":at}),
        )?;
        push(
            &mut e.wanted,
            "generations",
            json!({"space_id":space,"epoch":0,"retained_after_cursor":0,"updated_at":at}),
        )?;
        e.audit(
            space,
            actor,
            "space.create",
            ("space", space),
            Value::Null,
            json!({"name":name,"classification":"regular","isPersonal":personal}),
        )?;
        e.change(space, 0, "space")?;
        Ok(space)
    }
    fn list_spaces(&self, e: &mut Effects<'_>, attempt: usize) -> Result<Reply, BoxError> {
        let admin = matches!(self.case, "admin-state" | "worm-failure-state");
        if !admin && attempt == 0 {
            self.create_space(e, true)?;
        }
        let mut result = vec![];
        let member = self.actor();
        for row in rows(&e.wanted, "spaces")? {
            if admin || row["owner_user_id"] == member {
                result.push(json!({"id":row["id"],"name":row["name"],"isPersonal":row["is_personal"],"classification":"regular","role":if admin{"admin"}else{"manager"},"usedBytes":0,"changeSeq":row["change_seq"],"aclMode":"legacy","aclEpoch":0,"rootCapabilities":if admin{vec![]}else{capabilities(false)},"accessGovernanceEnabled":false}));
            }
        }
        assert_eq!(result.len(), 2);
        assert_eq!(
            result.iter().any(|r| r["id"] == self.foreign_space),
            admin || member == self.foreign
        );
        result.sort_by_cached_key(|r| (r["isPersonal"] != true, r["name"].to_string()));
        Ok((200, json!(result)))
    }
    fn patch_space(&self, e: &mut Effects<'_>) -> Result<(), BoxError> {
        let space = self.space;
        let i = id(&e.wanted, "spaces", "id", space)?;
        let row = &mut e.wanted["spaces"][i];
        let (action, before, after, fields) = match self.case {
            "policy-state" => (
                "policy.change",
                json!({"exportPolicy":{}}),
                json!({"exportPolicy":{"audit_reads":true}}),
                json!({"export_policy":{"audit_reads":true},"retention_days":30,"worm_mode":"governance","vault_quota_mb":100}),
            ),
            "quota-admin-state" => (
                "quota.change",
                json!({"quotaBytes":null}),
                json!({"quotaBytes":1000000}),
                json!({"quota_bytes":1000000}),
            ),
            _ => (
                "classification.change",
                json!({"classification":row["classification"]}),
                json!({"classification":"secure"}),
                json!({"classification":"secure"}),
            ),
        };
        patch(row, fields)?;
        e.audit(space, self.owner, action, ("space", space), before, after)?;
        e.change(space, 0, "space")
    }
    fn member(&self, e: &mut Effects<'_>, grant: bool, attempt: usize) -> Result<(), BoxError> {
        let (space, user) = (self.space, self.foreign);
        let actor = if self.case == "revoked-audit-state" {
            self.owner
        } else {
            self.actor()
        };
        let target = |r: &Value| r["space_id"] == space && r["user_id"] == user;
        let (action, after) = if grant {
            if attempt == 0 {
                let row = one(e.actual, "members", target)?;
                let at = e.window.time(row, "granted_at")?;
                push(
                    &mut e.wanted,
                    "members",
                    json!({"space_id":space,"user_id":user,"role":"viewer","granted_by":actor,"granted_at":at}),
                )?;
            }
            ("member.grant", json!({"userId":user,"role":"viewer"}))
        } else {
            one(&e.wanted, "members", target)?;
            e.wanted["members"]
                .as_array_mut()
                .unwrap()
                .retain(|r| !target(r));
            ("member.revoke", json!({"userId":user}))
        };
        let notes = if self.case == "delegated-folder" {
            json!("folder-admin")
        } else {
            Value::Null
        };
        e.audit_with_notes(
            space,
            actor,
            action,
            ("member", user),
            (Value::Null, after),
            notes,
        )?;
        e.change(space, 0, "member")
    }
    fn tree(&self, state: &Value) -> Result<Value, BoxError> {
        let mut result = vec![
            json!({"id":self.node,"parentId":null,"kind":"folder","name":"Documents","branchCount":0,"lock":null,"capabilities":capabilities(true),"traverseOnly":false}),
        ];
        if self.case == "file-lock-state" {
            let lock = one(state, "drive_file_locks", |r| r["space_id"] == self.space)?;
            result.push(json!({"id":state["files"][0]["node_id"],"parentId":null,"kind":"file","name":"preview.docx","branchCount":0,"size":CHUNK.len(),"contentType":"application/vnd.openxmlformats-officedocument.wordprocessingml.document","headVersionId":self.version,"capabilities":capabilities(true),"traverseOnly":false,"lock":{"holderId":self.owner,"holderName":"drive2-owner","mode":"soft","branchId":null,"acquiredAt":utc(&lock["acquired_at"])?,"expiresAt":utc(&lock["expires_at"])?}}));
        }
        Ok(json!(result))
    }
    fn metadata(&self, state: &Value) -> Result<Value, BoxError> {
        let deleted = if self.case == "deleted-node-state" {
            let row = one(state, "nodes", |r| r["id"] == self.node)?;
            json!(utc(&row["deleted_at"])?)
        } else {
            Value::Null
        };
        Ok(
            json!({"nodeId":self.node,"spaceId":self.space,"parentId":null,"kind":"folder","name":"Documents","deletedAt":deleted,"headVersionId":null,"contentSha256":null,"sizeBytes":null,"contentType":null,"branchCount":0,"capabilities":capabilities(true),"traverseOnly":false}),
        )
    }
    fn create_node(&self, e: &mut Effects<'_>) -> Result<i64, BoxError> {
        let space = self.space;
        let node = new_id(&e.wanted, e.actual, "nodes")?;
        let row = one(e.actual, "nodes", |r| r["id"] == node)?;
        let created = e.window.time(row, "created_at")?;
        push(
            &mut e.wanted,
            "nodes",
            json!({"id":node,"space_id":space,"parent_id":null,"kind":"file","name":"Created file.txt","deleted_at":null,"created_by":self.owner,"created_at":created,"purged_at":null,"purged_by":null}),
        )?;
        push(
            &mut e.wanted,
            "files",
            json!({"node_id":node,"space_id":space,"head_version_id":null,"size_bytes":0,"content_type":"text/plain"}),
        )?;
        push(
            &mut e.wanted,
            "closure",
            json!({"space_id":space,"ancestor_id":node,"descendant_id":node,"depth":0}),
        )?;
        e.audit(
            space,
            self.owner,
            "node.create",
            ("node", node),
            Value::Null,
            json!({"name":"Created file.txt","kind":"file","parentId":null}),
        )?;
        e.change(space, node, "create")?;
        Ok(node)
    }
    fn update_node(&self, e: &mut Effects<'_>) -> Result<(), BoxError> {
        let (space, node, owner) = (self.space, self.node, self.owner);
        let i = id(&e.wanted, "nodes", "id", node)?;
        let old = e.wanted["nodes"][i].clone();
        let row = one(e.actual, "nodes", |r| r["id"] == node)?;
        if self.route == "patch_node" {
            if self.case == "empty-patch-state" {
                return Ok(());
            }
            patch(
                &mut e.wanted["nodes"][i],
                json!({"name":"Renamed docs","parent_id":self.destination}),
            )?;
            if old["parent_id"].is_null() {
                push(
                    &mut e.wanted,
                    "closure",
                    json!({"space_id":space,"ancestor_id":self.destination,"descendant_id":node,"depth":1}),
                )?;
            }
            e.audit(
                space,
                owner,
                "node.rename",
                ("node", node),
                json!({"name":old["name"]}),
                json!({"name":"Renamed docs"}),
            )?;
            e.change(space, node, "rename")?;
            e.audit(
                space,
                owner,
                "node.move",
                ("node", node),
                json!({"parentId":old["parent_id"]}),
                json!({"parentId":self.destination}),
            )?;
            e.invalidate(space, None, Some(node), "tree_move")?;
            return e.change(space, node, "move");
        }
        let op = self.route.trim_end_matches("_node");
        let fields = match op {
            "trash" => json!({"deleted_at":e.window.time(row,"deleted_at")?}),
            "restore" => json!({"deleted_at":null}),
            "destroy" => json!({"purged_at":e.window.time(row,"purged_at")?,"purged_by":owner}),
            _ => return Err("unknown node mutation".into()),
        };
        patch(&mut e.wanted["nodes"][i], fields)?;
        e.audit(
            space,
            owner,
            &format!("node.{op}"),
            ("node", node),
            Value::Null,
            json!({}),
        )?;
        e.change(space, node, op)
    }
    fn chunk(&self, e: &mut Effects<'_>, attempt: usize) -> Result<(), BoxError> {
        let sha = chunk_sha();
        let claim = one(e.actual, "claims", |r| {
            r["user_id"] == self.owner && r["sha256"] == sha
        })?;
        let at = e.window.time(claim, "claimed_at")?;
        if attempt == 0 {
            push(
                &mut e.wanted,
                "chunks",
                json!({"scope_key":"g","sha256":sha,"size_bytes":CHUNK.len(),"ref_count":0,"storage_ref":format!("drive/g/{sha}"),"retain_until":null,"created_at":at,"worm_applied_until":null,"worm_pending":false}),
            )?;
            push(
                &mut e.wanted,
                "claims",
                json!({"scope_key":"g","sha256":sha,"user_id":self.owner,"claimed_at":at}),
            )?;
        } else {
            e.wanted["claims"][0]["claimed_at"] = at.clone();
        }
        if self.case == "bound-state" {
            let auth = one(e.actual, "authorizations", |r| r["user_id"] == self.owner)?;
            let at = e.window.time(auth, "created_at")?;
            let expiry = e.window.expires(auth, "expires_at", &at, 86400)?;
            push(
                &mut e.wanted,
                "authorizations",
                json!({"scope_key":"g","sha256":sha,"user_id":self.owner,"space_id":self.space,"target_node_id":self.node,"acl_epoch":0,"created_at":at,"expires_at":expiry}),
            )?;
        }
        Ok(())
    }
    pub(super) fn reply(
        &self,
        (status, body): &Reply,
        actual: u16,
        headers: &hyper::HeaderMap,
        bytes: &[u8],
    ) -> Result<(), BoxError> {
        let pdf = self.route == "preview" && *status < 300;
        let media = if *status >= 400 {
            Some("application/problem+json")
        } else if pdf {
            Some("application/pdf")
        } else if body.is_null() {
            None
        } else {
            Some("application/json")
        };
        if self.route == "head_chunk" {
            assert_eq!(actual, *status);
            assert!(bytes.is_empty());
            check::header(headers, "content-type", media)?;
            check::header(headers, "transfer-encoding", None)?;
            check::header(
                headers,
                "content-length",
                if *status >= 400 {
                    Some((serde_json::to_vec(body)?.len() + 1).to_string())
                } else {
                    None
                }
                .as_deref(),
            )?;
        } else {
            check::reply(actual, headers, bytes, *status, media)?;
            if pdf {
                let wanted = if *status == 206 {
                    &PREVIEW[2..=8]
                } else if self.case == "revoked-audit-state" {
                    &[]
                } else {
                    PREVIEW
                };
                assert_eq!(wanted, bytes);
            } else if body.is_null() {
                assert!(bytes.is_empty());
            } else {
                check::same("Drive response", body, &serde_json::from_slice(bytes)?)?;
            }
        }
        let range = format!("bytes 2-8/{}", PREVIEW.len());
        let mut extra = Vec::new();
        if body["instance"].as_str().is_some_and(|p| !p.is_empty()) {
            extra.push((
                "content-language",
                if self.case == "locale-state" {
                    "zh-CN"
                } else {
                    "en"
                },
            ));
        }
        if self.case.starts_with("commit-") {
            extra.push(("x-operation-id", headers["x-operation-id"].to_str()?));
        }
        if *status == 429 {
            extra.push(("retry-after", "60"));
        }
        if pdf || *status == 416 {
            extra.extend([
                ("accept-ranges", "bytes"),
                ("content-disposition", "inline"),
            ]);
        }
        if *status == 206 {
            extra.push(("content-range", &range));
        }
        check::api_headers(headers, "drive2-core", &extra)?;
        Ok(())
    }
    pub(super) fn storage(
        &self,
        reply: &Reply,
        observed: &[Value],
        stages: &mut std::collections::HashSet<String>,
    ) -> Result<(), BoxError> {
        let mut calls = Vec::new();
        let request = |method: &str, key: &str, query: &str, ct: &str, copy: &str, body: Value| json!({"method":method,"key":key,"query":query,"copy_source":copy,"content_type":ct,"body":body,"signature_valid":true});
        let payload = |bytes: &[u8]| json!({"sha256":format!("{:x}",Sha256::digest(bytes)),"length":bytes.len()});
        let case = self.case;
        if self.route == "preview" && reply.0 < 300 && case != "revoked-audit-state" {
            let key = format!("/mailblobs/drive/g/{:x}", Sha256::digest(PREVIEW));
            let mut row = request("GET", &key, "", "", "", json!(""));
            if reply.0 == 206 {
                row["range"] = json!("bytes=2-8");
            }
            calls.push(row);
        }
        if self.route == "put_chunk"
            && !matches!(
                case,
                "foreign" | "invalid" | "bad-binding-state" | "missing-space-state"
            )
        {
            let key = observed
                .first()
                .and_then(|v| v["key"].as_str())
                .ok_or("missing upload staging key")?;
            let suffix = key
                .strip_prefix("/mailblobs/tmp/upload/")
                .ok_or("wrong upload bucket or prefix")?;
            assert!(
                suffix.len() == 32
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    && stages.insert(key.to_owned())
            );
            let upload = "uploadId=drive2-upload";
            calls.push(request(
                "POST",
                key,
                "uploads",
                "application/octet-stream",
                "",
                json!(""),
            ));
            if case == "oversize-state" {
                calls.push(request("DELETE", key, upload, "", "", json!("")));
            } else if case != "storage-init-denied-state" {
                let bytes: &[u8] = match case {
                    "mismatch-state" => b"wrong hash",
                    "empty-state" => b"",
                    _ => CHUNK,
                };
                calls.push(request(
                    "PUT",
                    key,
                    &format!("partNumber=1&{upload}"),
                    "",
                    "",
                    payload(bytes),
                ));
                calls.push(request("POST",key,upload,"application/xml","",json!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>drive2</ETag></Part></CompleteMultipartUpload>")));
                if !matches!(case, "mismatch-state" | "empty-state") {
                    calls.push(request(
                        "PUT",
                        &format!("/mailblobs/drive/g/{}", chunk_sha()),
                        "",
                        "",
                        key.trim_start_matches('/'),
                        payload(b""),
                    ));
                }
                calls.push(request("DELETE", key, "", "", "", json!("")));
            }
        }
        Ok(check::same(
            "Drive S3 requests",
            &json!(calls),
            &json!(observed),
        )?)
    }
}
