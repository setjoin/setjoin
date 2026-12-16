//! Public permission projections, ACL invalidation and approval side effects.
use super::*;
const VIEWER: [&str; 5] = [
    "traverse",
    "list_children",
    "read_metadata",
    "preview",
    "download",
];
const MANAGER: [&str; 12] = [
    "create_child",
    "delete",
    "download",
    "list_children",
    "manage_acl",
    "modify_content",
    "move",
    "preview",
    "read_metadata",
    "rename",
    "traverse",
    "view_audit",
];
const REQUESTED: [&str; 2] = ["modify_content", "rename"];
const REASON: &str = "Need to update the quarterly forecast";

fn generation(state: &Value) -> Result<i64, BoxError> {
    Ok(one(state, "generations", |_| true)?["epoch"]
        .as_i64()
        .ok_or("missing ACL generation")?)
}
fn cursor(state: &Value) -> Result<String, BoxError> {
    let current = generation(state)?;
    let row = one(state, "invalidations", |r| r["resulting_epoch"] == current)?;
    Ok(row["cursor"]
        .as_i64()
        .ok_or("missing invalidation cursor")?
        .to_string())
}

impl AccessRequest<'_> {
    // The database defines jsonb text serialization. Supply an independently
    // constructed command and hash that canonical text outside the reducer.
    async fn digest(&self, payload: Value) -> Result<String, BoxError> {
        let text: String = self
            .world
            .c
            .query_one("SELECT $1::text::jsonb::text", &[&payload.to_string()])
            .await?
            .get(0);
        Ok(format!("{:x}", Sha256::digest(text.as_bytes())))
    }
    pub(super) fn permission_view(&self, e: &Effects<'_>) -> Result<Value, BoxError> {
        let w = self.world;
        let space = w.space.to_string();
        let node = w.folder.to_string();
        let epoch = generation(&e.wanted)?.to_string();
        Ok(match self.route.name {
            "node_access" => {
                let sources = MANAGER.map(|cap| json!({"capability":cap,"sourceKind":"space_role","sourceId":space,"anchorNodeId":null}));
                json!({"nodeId":node,"spaceId":space,"nodeName":"Restricted","nodeKind":"folder","aclMode":"acl",
                    "epoch":epoch,"capabilities":MANAGER,"traverseOnly":false,"canManage":true,"writesEnabled":true,
                    "governanceEnabled":false,"inheritanceBroken":false,"grants":[],"sources":sources,
                    "presets":["viewer","contributor","editor","folder_manager"]})
            }
            "inheritance_preview" => {
                let breaking = self.case != "current";
                json!({"nodeId":node,"spaceId":space,"epoch":epoch,"requestedBreak":breaking,"currentBreak":false,
                    "changed":breaking,"affectedNodeCount":2,"affectedPrincipalCount":0,"currentManagerSourceCount":1,
                    "mayRemoveOfflineContent":false})
            }
            "grant_preview" => {
                json!({"nodeId":node,"spaceId":space,"subjectKind":"user","subjectUserId":w.peer.user.to_string(),
                "subjectGroupId":null,"subjectGeneration":null,"preset":"viewer","capabilities":VIEWER,"propagation":"subtree",
                "startsAt":null,"expiresAt":null,"maxUses":null})
            }
            "quick_views" => {
                let grant = one(&e.wanted, "grants", |r| r["subject_user_id"] == w.peer.user)?;
                match self.case {
                    "success" => {
                        json!([{"kind":"share","nodeId":node,"spaceId":space,"name":"Restricted","nodeKind":"folder",
                        "spaceName":"Drive4","activeGrantCount":1,"sharedAt":grant["created_at"]}])
                    }
                    "received" => {
                        json!([{"kind":"shared","nodeId":node,"spaceId":space,"name":"Restricted","nodeKind":"folder",
                        "spaceName":"Drive4","source":"direct","preset":"viewer","sharedAt":grant["created_at"],"capabilities":VIEWER}])
                    }
                    "foreign" | "requests" | "shared" => json!([]),
                    other => return Err(format!("unknown quick view {other}").into()),
                }
            }
            route => return Err(format!("missing permission projection for {route}").into()),
        })
    }
    pub(super) async fn permission_write(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        let w = self.world;
        let space = w.space;
        let node = w.folder;
        let peer = w.peer.user;
        let epoch = generation(&e.wanted)?;
        let owner = w.owner.user;
        let next = (epoch + 1).to_string();
        if self.route.name == "inheritance_set" {
            let row = one(e.actual, "breaks", |r| r["node_id"] == node)?;
            let at = e.window.time(row, "created_at")?;
            push(
                &mut e.wanted,
                "breaks",
                json!({"space_id":space,"node_id":node,"created_by":owner,"created_at":at,"expected_epoch":epoch}),
            )?;
            e.invalidate(space, None, Some(node), "inheritance_break")?;
            e.audit(
                space,
                owner,
                "acl.inheritance.break",
                ("node", node),
                Value::Null,
                json!({"break":true}),
            )?;
            return Ok(
                json!({"nodeId":node.to_string(),"break":true,"epoch":next,"invalidationCursor":cursor(&e.wanted)?,"changed":true}),
            );
        }
        let creating = self.route.name == "grant";
        let id = if creating && !self.repeated {
            new_id(&e.wanted, e.actual, "grants")?
        } else {
            one(&e.wanted, "grants", |r| {
                r["node_id"] == node && r["subject_user_id"] == peer
            })?["id"]
                .as_i64()
                .ok_or("missing grant id")?
        };
        let mut response = if creating {
            json!({"grantId":id.to_string(),"spaceId":space.to_string(),"nodeId":node.to_string()})
        } else {
            json!({"grantId":id.to_string(),"state":"revoked"})
        };
        response["replayed"] = json!(self.repeated);
        if self.repeated {
            response["epoch"] = json!(epoch.to_string());
            return Ok(response);
        }
        let row = one(e.actual, "grants", |r| r["id"] == id)?;
        if creating {
            let at = e.window.time(row, "created_at")?;
            let reason = "quarterly review";
            let after = json!({"nodeId":node.to_string(),"subjectKind":"user","subjectId":peer.to_string(),"preset":"viewer","propagation":"subtree","expiresAt":null});
            let mut input = after.clone();
            input["capabilities"] = json!(VIEWER);
            input["startsAt"] = Value::Null;
            input["maxUses"] = Value::Null;
            input["reason"] = json!(reason);
            let digest = self.digest(input).await?;
            push(
                &mut e.wanted,
                "grants",
                json!({"id":id,"space_id":space,"node_id":node,"subject_user_id":peer,"preset":"viewer",
                "capabilities":VIEWER,"propagation":"subtree","source":"direct","state":"active","starts_at":null,"expires_at":null,
                "max_uses":null,"used_count":0,"created_by":owner,"created_at":at,"revoked_by":null,"revoked_at":null,"reason":reason,
                "idempotency_key":IDEMPOTENCY_KEY,"request_digest":digest,"subject_kind":"user","subject_group_id":null,
                "subject_generation":null,"approval_request_id":null}),
            )?;
            e.audit_with_notes(
                space,
                owner,
                "acl.grant",
                ("acl_grant", id),
                (Value::Null, after),
                json!(reason),
            )?;
        } else {
            let at = e.window.time(row, "revoked_at")?;
            patch(
                &mut e.wanted["grants"][0],
                json!({"state":"revoked","revoked_by":owner,"revoked_at":at,"reason":"cleanup"}),
            )?;
            e.audit_with_notes(
                space,
                owner,
                "acl.revoke",
                ("acl_grant", id),
                (json!({"state":"active"}), json!({"state":"revoked"})),
                json!("cleanup"),
            )?;
        }
        e.invalidate(space, Some(peer), Some(node), self.route.name)?;
        response["epoch"] = json!(next);
        response["invalidationCursor"] = json!(cursor(&e.wanted)?);
        Ok(response)
    }
    pub(super) async fn approval(
        &mut self,
        e: &mut Effects<'_>,
        body: &Value,
    ) -> Result<Value, BoxError> {
        let w = self.world;
        let actor = w.extra[0].user;
        let approver = w.extra[1].user;
        let approval_policy = w.policy.ok_or("missing approval policy")?;
        let policy = one(&e.wanted, "policies", |r| {
            r["approval_policy_id"] == approval_policy
        })?["id"]
            .as_i64()
            .ok_or("missing access policy")?;
        let epoch = generation(&e.wanted)?;
        let file = w.file;
        if self.route.name == "request_preview" {
            if self.case == "foreign" {
                return Ok(json!({"requestable":false}));
            }
            let expires = e.window.deadline(body, "expiresAt", 3600)?;
            return Ok(
                json!({"requestable":true,"policyId":policy.to_string(),"approvalPolicyId":approval_policy.to_string(),
                "spaceId":w.space.to_string(),"nodeId":file.to_string(),"subjectKind":"user","subjectUserId":actor.to_string(),
                "subjectGroupId":null,"capabilities":REQUESTED,"propagation":"self","expiresAt":expires,"maxUses":2,
                "emergency":false,"epoch":epoch.to_string(),"approverSpec":{"kind":"named","user_id":approver}}),
            );
        }
        if self.repeated {
            let prior = one(&e.wanted, "approvals", |r| r["requester_user_id"] == actor)?;
            return Ok(
                json!({"requestId":prior["id"].as_i64().unwrap().to_string(),"status":"pending","replayed":true}),
            );
        }
        let id = new_id(&e.wanted, e.actual, "approvals")?;
        let row = one(e.actual, "approvals", |r| r["id"] == id)?;
        let at = e.window.time(row, "created_at")?;
        let deadline = e.window.expires(row, "expires_at", &at, 48 * 3600)?;
        let subject = format!("Drive access request {file}");
        push(
            &mut e.wanted,
            "approvals",
            json!({"id":id,"consumer_type":"drive.access","requester_user_id":actor,
            "subject":subject,"payload":{"detail":"stored in drive_access_request_details"},"policy_id":approval_policy,
            "approver_kind":"user","approver_ref":approver,"status":"pending","revision":1,"decided_by_user_id":null,"decided_at":null,
            "decision_comment":null,"created_at":at,"expires_at":deadline,"domain_id":w.owner.domain}),
        )?;
        let detail = one(e.actual, "request_details", |r| r["request_id"] == id)?;
        let expires = e
            .window
            .expires(detail, "requested_expires_at", &at, 3600)?;
        let created = e.window.time(detail, "created_at")?;
        let digest = self
            .digest(json!({"nodeId":file.to_string(),"subjectKind":"user","subjectId":actor.to_string(),
            "capabilities":REQUESTED,"propagation":"self","durationMinutes":60,"maxUses":2,"emergency":false,"reason":REASON}))
            .await?;
        push(
            &mut e.wanted,
            "request_details",
            json!({"request_id":id,"requester_user_id":actor,"policy_id":policy,"space_id":w.space,
            "node_id":file,"subject_kind":"user","subject_user_id":actor,"subject_group_id":null,"requested_capabilities":REQUESTED,
            "requested_propagation":"self","requested_expires_at":expires,"requested_max_uses":2,"applied_capabilities":null,
            "applied_propagation":null,"applied_expires_at":null,"applied_max_uses":null,"emergency":false,"mfa_session_id":null,
            "reason":REASON,"expected_epoch":epoch,"idempotency_key":IDEMPOTENCY_KEY,"request_digest":digest,"grant_id":null,"created_at":created,"applied_at":null}),
        )?;
        let audit = appended(&e.wanted, e.actual, "core_audit")?;
        let when = e.window.time(audit, "occurred_at")?;
        push(
            &mut e.wanted,
            "core_audit",
            json!({"id":audit["id"],"occurred_at":when,"user_id":actor,"ip":null,"action":"approval_created",
            "target_type":"approval_request","target_id":id,"before_state":null,"after_state":{"consumer_type":"drive.access","subject":subject},"notes":null}),
        )?;
        e.audit_with_notes(
            w.space,
            actor,
            "acl.request",
            ("node", file),
            (
                Value::Null,
                json!({"requestId":id.to_string(),"subjectKind":"user","subjectId":actor.to_string(),"emergency":false}),
            ),
            json!(REASON),
        )?;
        self.approvals
            .push(json!({"request_id":id,"consumer_type":"drive.access"}));
        self.requests
            .push(json!({"requestId":id.to_string(),"status":"pending"}));
        Ok(json!({"requestId":id.to_string(),"status":"pending","replayed":false}))
    }
}
