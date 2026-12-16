//! Expectations for mounted Drive permission and collaboration endpoints.
use super::*;
#[path = "drive_c_permissions.rs"]
mod permissions;

pub(super) struct AccessRequest<'a> {
    world: &'a World,
    route: &'a Route,
    case: &'a str,
    path: &'a str,
    actor: i64,
    repeated: bool,
    pub requests: Vec<Value>,
    pub approvals: Vec<Value>,
}
impl<'a> AccessRequest<'a> {
    pub(super) fn new(
        world: &'a World,
        route: &'a Route,
        case: &'a str,
        path: &'a str,
        actor: i64,
        attempt: usize,
    ) -> Self {
        Self {
            world,
            route,
            case,
            path,
            actor,
            repeated: attempt != 0,
            requests: vec![],
            approvals: vec![],
        }
    }
    fn failure(&self) -> Option<(u16, Value)> {
        let plain = |status, detail| problem(status, self.path, detail, "", "");
        let missing = || problem(404, self.path, "notFound", "not-found", "BZ139");
        let malformed = || plain(400, "invalid JSON");
        let invalid = || plain(422, "invalid Drive access input");
        Some(match (self.route.name, self.case) {
            (_, "feature_off") => problem(404, "", "not found", "", ""),
            (
                _,
                "duplicate" | "trailer" | "unknown_field" | "folded_keys" | "null_body"
                | "bad_type" | "cross_fields",
            ) => malformed(),
            (_, "rate_limited") => plain(429, "too many permission changes; retry later"),
            (_, "bad_key" | "advanced_off" | "bad_reason") => invalid(),
            (_, "bad_max") => plain(422, "invalid max"),
            (_, "bad_op") => problem(
                422,
                self.path,
                "unprocessable",
                "invalid-arguments",
                "BZ141",
            ),
            (_, "stale_epoch") => plain(409, "conflict"),
            ("asof", "invalid") => {
                let mut v = plain(422, "at must be an RFC3339 timestamp");
                v.1["type"] = json!("https://setjoin.com/errors/validation-failed");
                v.1["title"] = json!("Validation Failed");
                v
            }
            ("watches", "invalid") => return None,
            (
                "grant_preview"
                | "revoke"
                | "inheritance_preview"
                | "request_preview"
                | "request_create",
                "invalid",
            ) => malformed(),
            ("acl_subjects" | "grant" | "inheritance_set" | "quick_views", "invalid") => invalid(),
            ("lock_put" | "lock_delete", "invalid") => plain(400, "invalid file id"),
            ("lock_list", "invalid") => plain(400, "invalid space id"),
            (_, "invalid") => plain(400, "invalid node id"),
            ("watches" | "acl_subjects" | "quick_views" | "request_preview", "foreign") => {
                return None
            }
            ("folder_admins", "foreign") => plain(404, "node not found"),
            ("lock_delete", "foreign") => {
                problem(403, self.path, "forbidden", "forbidden", "BZ140")
            }
            (
                "node_access"
                | "grant_preview"
                | "grant"
                | "revoke"
                | "inheritance_set"
                | "inheritance_preview"
                | "request_create",
                "foreign",
            ) => plain(403, "forbidden"),
            (_, "foreign") => missing(),
            ("folder_admin_delete" | "watch_delete", "repeat") if self.repeated => missing(),
            ("inheritance_set", "repeat") if self.repeated => plain(403, "forbidden"),
            _ => return None,
        })
    }
    pub(super) async fn verify(
        &mut self,
        e: &mut Effects<'_>,
        status: u16,
        headers: &hyper::HeaderMap,
        bytes: &[u8],
    ) -> Result<(), BoxError> {
        let failure = self.failure();
        let expected = failure.as_ref().map(|(s, _)| *s).unwrap_or(self.route.ok);
        let media = match expected {
            204 => None,
            400.. => Some("application/problem+json"),
            _ => Some("application/json"),
        };
        check::reply(status, headers, bytes, expected, media)?;
        let mut extra = Vec::new();
        if expected >= 400 && self.case != "feature_off" {
            extra.push(("content-language", "en"));
        }
        if expected == 429 {
            extra.push(("retry-after", "60"));
        }
        check::api_headers(headers, REQUEST_ID, &extra)?;
        let body = if status == 204 {
            Value::Null
        } else {
            serde_json::from_slice(bytes)?
        };
        // ACL throttling commits independently after transport validation. Even
        // a rejected mutation consumes one slot. A pre-existing block stays put.
        if matches!(
            self.route.name,
            "grant" | "revoke" | "inheritance_set" | "request_create"
        ) && matches!(self.case, "success" | "repeat" | "foreign" | "stale_epoch")
        {
            e.rate(&format!("drive:acl-mutation:{}", self.actor))?;
        }
        let wanted = if let Some((_, problem)) = failure {
            problem
        } else {
            match self.route.name {
                "grant" | "revoke" | "inheritance_set" => self.permission_write(e).await?,
                "request_create" | "request_preview" => self.approval(e, &body).await?,
                "folder_admin_put" | "folder_admin_delete" => self.admin(e)?,
                "lock_put" | "lock_delete" => self.lock(e)?,
                "watch_put" | "watch_delete" => self.watch(e)?,
                _ => self.view(e)?,
            }
        };
        check::same("Drive access response", &wanted, &body)?;
        Ok(())
    }
    fn view(&self, e: &Effects<'_>) -> Result<Value, BoxError> {
        let w = self.world;
        let state = &e.wanted;
        let folder = w.folder;
        let owner = w.owner.user;
        let peer = w.peer.user;
        Ok(match self.route.name {
            "acl_subjects" if matches!(self.case, "foreign" | "groups") => json!([]),
            "acl_subjects" => {
                let user = one(state, "users", |r| r["id"] == peer)?;
                json!([{"kind":"user","id":peer.to_string(),"label":"drive4-peer","secondary":user["email"]}])
            }
            "folder_admins" => {
                let row = one(state, "folder_admins", |r| r["user_id"] == peer)?;
                json!([{"userId":peer,"displayName":"drive4-peer","grantedBy":owner,"grantedAt":utc(&row["granted_at"])?}])
            }
            "lock_list" => {
                let lock = one(state, "locks", |r| r["node_id"] == w.file)?;
                json!({"locks":[{"nodeId":w.file,"name":"Budget.txt","holderId":owner,"holderName":"drive4-owner","mode":"soft","branchId":null,"acquiredAt":lock["acquired_at"],"expiresAt":lock["expires_at"],"deviceLabel":"drive4-device"}]})
            }
            "watches" if self.case == "foreign" => json!([]),
            "watches" => {
                json!([{"nodeId":folder,"nodeName":"Restricted","kind":"folder","ops":null}])
            }
            "asof" if self.case == "offset_time" => json!({"items":[]}),
            "asof" => {
                // A file with no main-line version did not exist at this time.
                let item = |id: i64, parent: Option<i64>, name: &str| json!({"id":id,"parentId":parent,"name":name,"kind":"folder","versionId":null,"versionCreatedAt":null,"sizeBytes":null,"contentType":null,"liveNow":true});
                json!({"items":[item(w.root,None,"Root"),item(folder,Some(w.root),"Restricted")]})
            }
            _ => self.permission_view(e)?,
        })
    }
    fn admin(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        let w = self.world;
        let node = w.folder;
        let peer = w.peer.user;
        let action = if self.route.name == "folder_admin_put" {
            let row = one(e.actual, "folder_admins", |r| r["user_id"] == peer)?;
            let at = e.window.time(row, "granted_at")?;
            e.wanted["folder_admins"] = json!([{"node_id":node,"space_id":w.space,"user_id":peer,"granted_by":self.actor,"granted_at":at}]);
            "folderadmin.grant"
        } else {
            e.wanted["folder_admins"] = json!([]);
            "folderadmin.revoke"
        };
        e.audit(
            w.space,
            self.actor,
            action,
            ("node", node),
            Value::Null,
            json!({"userId":peer}),
        )?;
        e.change(w.space, node, "update")?;
        Ok(Value::Null)
    }
    fn watch(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        if self.route.name == "watch_delete" {
            e.wanted["watches"] = json!([]);
        } else if !self.repeated {
            let row = one(e.actual, "watches", |r| r["user_id"] == self.actor)?;
            let created = e.window.time(row, "created_at")?;
            let ops = match self.case {
                "empty_ops" => json!([]),
                "empty_body" => Value::Null,
                _ => json!(["create", "rename"]),
            };
            push(
                &mut e.wanted,
                "watches",
                json!({"node_id":self.world.folder,"user_id":self.actor,"ops":ops,"created_at":created}),
            )?;
        }
        Ok(Value::Null)
    }
    fn lock(&self, e: &mut Effects<'_>) -> Result<Value, BoxError> {
        let w = self.world;
        let space = w.space;
        let file = w.file;
        let presence = json!({"spaceId":space,"kind":"lock","nodeId":file});
        if self.route.name == "lock_delete" {
            if !self.repeated {
                e.wanted["locks"] = json!([]);
                e.audit(
                    space,
                    self.actor,
                    "lock.release",
                    ("node", file),
                    Value::Null,
                    json!({"mode":"soft"}),
                )?;
                e.drive.push(presence);
            }
            return Ok(Value::Null);
        }
        let explicit = matches!(self.case, "success" | "repeat");
        let ttl = if explicit { 3600 } else { 8 * 3600 };
        let device = explicit.then_some("drive4-device");
        let mode = if self.case == "hard" { "hard" } else { "soft" };
        let lock = one(e.actual, "locks", |r| r["node_id"] == file)?;
        let expires = if self.repeated {
            let expires = e.window.deadline(lock, "expires_at", ttl)?;
            e.wanted["locks"][0]["expires_at"] = expires.clone();
            expires
        } else {
            let start = e.window.time(lock, "acquired_at")?;
            let expires = e.window.expires(lock, "expires_at", &start, ttl)?;
            let version = one(&e.wanted, "files", |r| r["node_id"] == file)?["head_version_id"]
                .as_i64()
                .ok_or("lock needs a saved version")?;
            push(
                &mut e.wanted,
                "locks",
                json!({"node_id":file,"space_id":space,"user_id":self.actor,"branch_id":null,"version_id":version,"device_label":device,"mode":mode,"acquired_at":start,"expires_at":expires}),
            )?;
            e.audit(
                space,
                self.actor,
                "lock.acquire",
                ("node", file),
                Value::Null,
                json!({"mode":mode,"branchId":null}),
            )?;
            e.drive.push(presence);
            expires
        };
        Ok(
            json!({"status":if self.repeated {"renewed"}else{"acquired"},"mode":mode,"expiresAt":expires}),
        )
    }
}

#[test]
fn subjects_and_anchors_remain_distinct_when_ids_overlap() {
    let stored = json!({"spaceId":"7","nodeId":"7","subjectUserId":"20","grants":[{"id":"7","subjectUserId":"20"}]});
    let mut moved = stored.clone();
    moved["grants"][0]["subjectUserId"] = json!("7");
    assert!(check::same("subject", &stored, &moved).is_err());
    moved = stored.clone();
    moved["nodeId"] = json!(7);
    assert!(check::same("anchor", &stored, &moved).is_err());
}
