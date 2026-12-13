//! Native mailbox, folder and console-permission assertions.
use super::{
    plan::{self, Fx, Plan},
    REQUEST_ID,
};
use crate::calendar_mail_checks::{denied, increment, row, Reply, Window};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check::{self, row_mut};
use tokio_postgres::Client;

pub(super) struct Call<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub fx: &'a Fx,
    pub p: &'a Plan,
    pub attempt: usize,
    pub fault: Option<&'a str>,
}
#[derive(Default)]
pub(super) struct Changes {
    pub audits: Vec<Value>,
    pub alerts: Vec<Value>,
    pub revoked: Vec<Value>,
    pub created: Vec<Value>,
    pub decided: Vec<Value>,
    pub lifecycle: Vec<Value>,
    pub receipt: Option<&'static str>,
}

pub(super) fn items(v: &Value) -> Result<&[Value], BoxError> {
    Ok(v.as_array().ok_or("missing row set")?)
}
pub(super) fn rows(v: &mut Value) -> Result<&mut Vec<Value>, BoxError> {
    Ok(v.as_array_mut().ok_or("missing row set")?)
}

pub(super) fn remove_mailbox(expected: &mut Value, id: i64) -> Result<(), BoxError> {
    row(&expected["mailboxes"], "id", &json!(id))?;
    rows(&mut expected["mailboxes"])?.retain(|m| m["id"] != id);
    for table in [
        "folders",
        "tags",
        "aliases",
        "messages",
        "lifecycle",
        "claims",
    ] {
        rows(&mut expected[table])?.retain(|r| r["mailbox_id"] != id);
    }
    Ok(())
}

impl Call<'_> {
    pub(super) async fn verify(
        &self,
        c: &Client,
        reply: &Reply,
        expected: &mut Value,
        after: &Value,
        window: &Window,
    ) -> Result<Changes, BoxError> {
        let mut changes = Changes::default();
        if matches!(self.label, "denied" | "wrong-perm") {
            let perm = match self.action {
                "list" | "get" | "folders" => {
                    "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
                }
                a if plan::is_lifecycle(a) => "users.delete",
                _ => "users.create",
            };
            reply.json(REQUEST_ID, 403, &check::problem(403, "", "Forbidden"), &[])?;
            changes.audits.push(denied(&self.p.path, perm));
            changes.receipt = Some("console.denied");
        } else if plan::is_lifecycle(self.action) {
            self.lifecycle(c, reply, expected, after, window, &mut changes)
                .await?;
        } else if let Some((status, detail)) = self.refusal() {
            reply.json(
                REQUEST_ID,
                status,
                &check::problem(status, &self.p.path, detail),
                &[("content-language", "en")],
            )?;
            changes.receipt = match (self.action, self.label) {
                ("update", "foreign" | "missing") => Some("mailbox.update"),
                ("delete", "missing-global") => Some("mailbox.delete"),
                _ => None,
            };
        } else {
            changes.receipt = match self.action {
                "list" | "get" | "folders" => {
                    let body = self.read(expected)?;
                    reply.json(REQUEST_ID, 200, &body, &[])?;
                    None
                }
                "create" => {
                    self.create(reply, expected, after, window)?;
                    Some("mailbox.create")
                }
                "update" => {
                    reply.api(REQUEST_ID, 204, None, &[])?;
                    self.update(expected, after, window)?;
                    Some("mailbox.update")
                }
                "delete" => {
                    reply.api(REQUEST_ID, 204, None, &[])?;
                    remove_mailbox(expected, self.fx.s)?;
                    Some("mailbox.delete")
                }
                "folder-create" => {
                    self.folder_create(reply, expected, after)?;
                    Some("folder.create")
                }
                "folder-update" | "folder-delete" => {
                    reply.api(REQUEST_ID, 204, None, &[])?;
                    self.folder_edit(expected)?;
                    Some(if self.action == "folder-update" {
                        "folder.update"
                    } else {
                        "folder.delete"
                    })
                }
                _ => return Err("unknown mailbox operation".into()),
            };
        }
        Ok(changes)
    }

    fn refusal(&self) -> Option<(u16, &'static str)> {
        let gone = (404, "mailbox not found");
        let foreign = (403, "access denied: mailbox not in domain scope");
        let db = (500, "database error");
        let result=match (self.action,self.label) {
            ("list","bad-list-row")=>db,
            ("get","invalid")|("update"|"delete","invalid")|("folders","invalid"|"zero")|("folder-create","invalid"|"invalid-mailbox")=>(400,"invalid mailbox id"),
            ("get","zero"|"foreign"|"missing")|("update","missing"|"foreign")|("delete","missing"|"missing-global")|("folders","missing")=>gone,
            ("create","invalid")=>(400,"userId and email required"),
            ("create","bad-email"|"leading-comment")=>(400,"invalid email format"),
            ("create","dots")=>(400,"local-part contains consecutive dots"),
            ("create","leading-dot")=>(400,"local-part starts with a dot"),
            ("create","no-dot-domain")=>(400,"domain must contain at least one dot"),
            ("create","underscore-domain")=>(400,"domain contains underscore"),
            ("create","long-email")=>(400,"email exceeds 254 characters"),
            ("create","type-group")=>(400,"mailbox type must be personal; groups, shared, and resource mailboxes are created via their own endpoints"),
            ("create","guest")=>(409,"guest accounts are managed via the guest console (/admin/guests), not the generic user endpoints"),
            ("create","unknown-user")=>(400,"user not found"),
            ("create","foreign")=>(403,"user is not in your domain scope"),
            ("create","dup"|"no-primary")|("create","repeat") if self.label!="repeat"||self.attempt!=0=>db,
            ("update","huge-purge"|"huge-purge-missing")=>db,
            ("delete","repeat") if self.attempt!=0=>gone,
            ("delete","gate")=>(409,"direct mailbox deletion is disabled; detach and retain the mailbox, then use the independently approved purge workflow"),
            ("delete"|"folders"|"folder-create"|"folder-update"|"folder-delete","foreign")=>foreign,
            ("folder-update"|"folder-delete","invalid"|"invalid-mailbox"|"bad-folder")=>(400,"invalid id"),
            ("folder-create"|"folder-update","name-empty")=>(400,"name required"),
            ("folder-create","parent-zero"|"parent-negative"|"parent-missing")=>(400,"parent folder not found"),
            ("folder-create","dup"|"path-clash")=>db,
            ("folder-create","repeat") if self.attempt!=0=>db,
            (_,"bad-json"|"typed"|"folded")=>(400,"invalid JSON"),
            _=>return None,
        };
        Some(result)
    }

    fn read(&self, s: &Value) -> Result<Value, BoxError> {
        let f = self.fx;
        let mailbox = |id: i64| -> Result<Value, BoxError> {
            let m = row(&s["mailboxes"], "id", &json!(id))?;
            let ts: jiff::Timestamp = m["created_at"]
                .as_str()
                .ok_or("mailbox creation time")?
                .parse()?;
            Ok(
                json!({"id":id,"userId":m["user_id"],"userEmail":m["user_email"],"email":m["email"],
                "displayName":m["display_name"],"type":"personal","isPrimary":m["is_primary"],"quotaBytes":m["quota_bytes"],
                "usedBytes":m["used_bytes"],"enabled":m["enabled"],"createdAt":ts.to_string(),"domainName":m["domain_name"],
                "litigationHold":m["litigation_hold"],"deletedPurgeDays":m["deleted_purge_days"],"spamPurgeDays":m["spam_purge_days"]}),
            )
        };
        if self.action == "list" {
            let ids = match self.label {
                _ if self.fault == Some("no-tenant-filter") => vec![],
                "q" | "global-q" => vec![f.s],
                "user" | "user-wins" => vec![f.s, f.tm],
                "user-bad" | "foreign" | "big-offset" => vec![],
                "paging" => vec![f.s],
                "success" | "invalid" | "q-escape" | "big-limit" => {
                    vec![f.rm, f.s, f.tm, f.a.mailbox]
                }
                _ => return Err("unknown mailbox query".into()),
            };
            return Ok(Value::Array(
                ids.into_iter()
                    .map(mailbox)
                    .collect::<Result<Vec<_>, _>>()?,
            ));
        }
        let id = if self.label == "global" {
            f.b.mailbox
        } else {
            f.s
        };
        if self.action == "get" {
            return mailbox(id);
        }
        if self.label == "missing-global" {
            return Ok(json!([]));
        }
        let tags = items(&s["tags"])?;
        let mut result = Vec::new();
        for folder in items(&s["folders"])?
            .iter()
            .filter(|r| r["mailbox_id"] == id)
        {
            let tag = tags
                .iter()
                .find(|r| r["mailbox_id"] == id && r["name"] == folder["name"]);
            let count = |field: &str| tag.and_then(|t| t[field].as_i64()).unwrap_or_default();
            result.push(json!({"id":folder["id"],"mailboxId":id,"name":folder["name"],"role":folder["role"].as_str().unwrap_or(""),
                "path":folder["path"],"totalCount":count("total_count"),"unreadCount":count("unread_count")}));
        }
        result.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
        Ok(Value::Array(result))
    }

    fn update(&self, s: &mut Value, after: &Value, window: &Window) -> Result<(), BoxError> {
        let patch: Value = serde_json::from_str(&self.p.body)?;
        let id = json!(self.fx.s);
        let m = row_mut(&mut s["mailboxes"], "id", &id)?;
        for (key, column) in [
            ("displayName", "display_name"),
            ("quotaBytes", "quota_bytes"),
            ("enabled", "enabled"),
            ("litigationHold", "litigation_hold"),
        ] {
            if !patch[key].is_null() {
                m[column] = patch[key].clone();
            }
        }
        m["deleted_purge_days"] = patch["deletedPurgeDays"].clone();
        m["spam_purge_days"] = patch["spamPurgeDays"].clone();
        m["updated_at"] = window.stamp(&row(&after["mailboxes"], "id", &id)?["updated_at"])?;
        let enabled = m["enabled"] == true;
        // With lifecycle disabled the compatibility trigger mirrors every UPDATE OF enabled.
        let l = row_mut(&mut s["lifecycle"], "mailbox_id", &id)?;
        l["access_state"] = json!(if enabled { "active" } else { "suspended" });
        increment(&mut l["generation"])?;
        l["updated_at"] =
            window.stamp(&row(&after["lifecycle"], "mailbox_id", &id)?["updated_at"])?;
        if self.fault == Some("double-bump") {
            let other = row_mut(&mut s["mailboxes"], "id", &json!(self.fx.tm))?;
            increment(&mut other["jmap_email_state"])?;
            increment(&mut other["jmap_email_state"])?;
        }
        Ok(())
    }

    fn create(
        &self,
        reply: &Reply,
        s: &mut Value,
        after: &Value,
        window: &Window,
    ) -> Result<(), BoxError> {
        let body: Value = serde_json::from_str(&self.p.body)?;
        let email = match self.label {
            "quoted-display" => &json!(format!("mbox1-new@{}", self.fx.a_domain)),
            _ => &body["email"],
        };
        let inserted = row(&after["mailboxes"], "email", email)?;
        let id = fresh_id(inserted, &s["mailboxes"])?;
        reply.json(REQUEST_ID, 201, &json!({"id":id}), &[])?;
        // The freshly provisioned reconnect mailbox is an untouched default fixture.
        let template = json!(self.fx.rm);
        let mut m = row(&s["mailboxes"], "id", &template)?.clone();
        m["id"] = json!(id);
        m["user_id"] = body["userId"].clone();
        m["user_email"] = json!(format!("mbox1-t@{}", self.fx.a_domain));
        m["is_primary"] = json!(false);
        m["email"] = email.clone();
        m["display_name"] = body.get("displayName").unwrap_or(email).clone();
        m["quota_bytes"] = json!(body["quotaBytes"]
            .as_i64()
            .filter(|q| *q > 0)
            .unwrap_or(53_687_091_200));
        let created = window.stamp(&inserted["created_at"])?;
        m["created_at"] = created.clone();
        m["updated_at"] = created.clone();
        rows(&mut s["mailboxes"])?.push(m);
        let mut lifecycle = row(&s["lifecycle"], "mailbox_id", &template)?.clone();
        lifecycle["mailbox_id"] = json!(id);
        lifecycle["was_primary"] = json!(false);
        lifecycle["bound_user_id"] = body["userId"].clone();
        lifecycle["updated_at"] = created.clone();
        rows(&mut s["lifecycle"])?.push(lifecycle);
        rows(&mut s["claims"])?.push(
            json!({"mailbox_id":id,"normalized_address":email,"address_kind":"primary",
            "claim_state":"active","generation":1,"claimed_at":created,"released_at":null}),
        );
        for table in ["folders", "tags"] {
            let defaults = items(&s[table])?
                .iter()
                .filter(|r| r["mailbox_id"] == template)
                .cloned()
                .collect::<Vec<_>>();
            if defaults.is_empty() {
                return Err("missing provisioned defaults".into());
            }
            for mut wanted in defaults {
                let new = items(&after[table])?
                    .iter()
                    .find(|r| r["mailbox_id"] == id && r["name"] == wanted["name"])
                    .ok_or("missing default row")?;
                wanted["mailbox_id"] = json!(id);
                wanted["id"] = json!(fresh_id(new, &s[table])?);
                rows(&mut s[table])?.push(wanted);
            }
        }
        Ok(())
    }

    fn folder_create(&self, reply: &Reply, s: &mut Value, after: &Value) -> Result<(), BoxError> {
        let mailbox = self.fx.s;
        let body: Value = serde_json::from_str(&self.p.body)?;
        let parent = &body["parentId"];
        let name = body["name"].as_str().ok_or("folder name")?;
        let path = if parent.is_null() {
            name.to_owned()
        } else {
            format!("Projects/{name}")
        };
        let id = fresh_id(child(&after["folders"], mailbox, name)?, &s["folders"])?;
        reply.json(REQUEST_ID, 201, &json!({"id":id}), &[])?;
        rows(&mut s["folders"])?.push(json!({"id":id,"mailbox_id":mailbox,"name":name,"role":null,"path":path,"parent_id":parent}));
        // The reducer attempts the paired tag with the same parent id. A missing
        // tag parent rejects just that statement inside its savepoint.
        if parent.is_null() || items(&s["tags"])?.iter().any(|r| &r["id"] == parent) {
            let tag_id = fresh_id(child(&after["tags"], mailbox, name)?, &s["tags"])?;
            rows(&mut s["tags"])?.push(json!({"id":tag_id,"mailbox_id":mailbox,"name":name,"tag_type":"user","sort_order":100,
                "imap_expose":true,"parent_id":parent,"total_count":0,"unread_count":0}));
        }
        Ok(())
    }

    fn folder_edit(&self, s: &mut Value) -> Result<(), BoxError> {
        let deleting = self.action == "folder-delete";
        if matches!(self.label, "other-mailbox" | "missing-folder") || deleting && self.attempt != 0
        {
            return Ok(());
        }
        let f = self.fx;
        let id = if self.label == "child" {
            f.child
        } else {
            f.proj
        };
        let old = row(&s["folders"], "id", &json!(id))?["name"]
            .as_str()
            .ok_or("missing old name")?
            .to_owned();
        let tag_id = child(&s["tags"], f.s, &old)?["id"].clone();
        if deleting {
            rows(&mut s["folders"])?.retain(|r| r["id"] != id && r["parent_id"] != id);
            rows(&mut s["tags"])?.retain(|r| r["id"] != tag_id);
        } else {
            let body: Value = serde_json::from_str(&self.p.body)?;
            let folder = row_mut(&mut s["folders"], "id", &json!(id))?;
            folder["name"] = body["name"].clone();
            folder["path"] = match self.label {
                "child" => json!("Projects/2027"),
                // regexp_replace expands the unmatched capture reference.
                "backslash" => json!("ab"),
                _ => body["name"].clone(),
            };
            if !matches!(self.label, "tag-clash" | "collision") {
                row_mut(&mut s["tags"], "id", &tag_id)?["name"] = body["name"].clone();
            }
        }
        Ok(())
    }
}

fn fresh_id(r: &Value, old: &Value) -> Result<i64, BoxError> {
    let id = r["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or("invalid generated id")?;
    if items(old)?.iter().any(|r| r["id"] == id) {
        return Err("reused row id".into());
    }
    Ok(id)
}

fn child<'a>(v: &'a Value, id: i64, name: &str) -> Result<&'a Value, BoxError> {
    Ok(items(v)?
        .iter()
        .find(|r| r["mailbox_id"] == id && r["name"] == name)
        .ok_or("missing folder or tag")?)
}
