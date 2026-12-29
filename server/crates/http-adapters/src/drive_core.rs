//! Core Drive HTTP translation. User identity is sealed by shared admission.
use super::*;
pub struct CoreRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub store: Option<Arc<crate::blob_store::S3Store>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}
impl<K: KeySource + 'static> Intercept for CoreRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        (r.uri().path() == "/api/drive/spaces"
            && matches!(r.method().as_str(), "GET" | "HEAD" | "POST"))
            || (matches!(r.method().as_str(), "GET" | "HEAD" | "POST")
                && crate::routes::path_score("/api/drive/spaces/{id}/members", r.uri().path())
                    .is_some())
            || (matches!(r.method().as_str(), "GET" | "HEAD")
                && crate::routes::path_score("/api/drive/spaces/{id}/tree", r.uri().path())
                    .is_some())
            || (matches!(r.method().as_str(), "GET" | "HEAD" | "POST")
                && r.uri().path() == "/api/drive/nodes")
            || (matches!(r.method().as_str(), "GET" | "HEAD")
                && r.uri().path() == "/api/drive/changes")
            || (matches!(r.method().as_str(), "GET" | "HEAD")
                && r.uri().path() == "/api/drive/access-invalidations")
            || (matches!(r.method().as_str(), "GET" | "HEAD")
                && r.uri().path() == "/api/drive/visibility-snapshot")
            || (r.method() == hyper::Method::DELETE
                && crate::routes::path_score(
                    "/api/drive/spaces/{id}/members/{userId}",
                    r.uri().path(),
                )
                .is_some())
            || (r.method() == hyper::Method::PATCH
                && crate::routes::path_score("/api/drive/spaces/{id}", r.uri().path()).is_some())
            || (r.method() == hyper::Method::PATCH
                && crate::routes::path_score("/api/drive/nodes/{id}", r.uri().path()).is_some())
            || (r.method() == hyper::Method::POST
                && crate::routes::path_score("/api/drive/nodes/{id}/trash", r.uri().path())
                    .is_some())
            || (r.method() == hyper::Method::POST
                && crate::routes::path_score("/api/drive/nodes/{id}/restore", r.uri().path())
                    .is_some())
            || (r.method() == hyper::Method::DELETE
                && crate::routes::path_score("/api/drive/nodes/{id}", r.uri().path()).is_some())
            || (matches!(r.method().as_str(), "HEAD" | "PUT")
                && crate::routes::path_score("/api/drive/chunks/{sha256}", r.uri().path())
                    .is_some())
            || (matches!(r.method().as_str(), "GET" | "HEAD")
                && crate::routes::path_score("/api/drive/versions/{id}/preview", r.uri().path())
                    .is_some())
    }
    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_drive_user_request(&exec, &keys, &issuer, &h, s, "/api/drive/")
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, _worker, keys, issuer, store, factory) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.store.clone(),
            self.tx_factory.clone(),
        );
        let language = locale(r.headers());
        Box::pin(async move {
            let mut response=async move {
            let verdict = crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::DriveUser).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let Some(operation) = crate::jmap::random() else {
                let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]);
                return problem(503, "service unavailable", None, &c, id);
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            match setjoin_drive::feature_enabled(&factory, "feature.drive").await {
                Ok(true) => {}
                Ok(false) | Err(_) => return problem(404, "not found", None, &c, id),
            }
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return problem(500, "database error", None, &c, id);
            };
            let decoded = setjoin_http_wire::query::path_text(r.uri().path());
            let path = decoded.strip_prefix("/api").unwrap_or(&decoded).to_owned();
            if path.starts_with("/drive/versions/") {
                let Some(version) = segment(&r,3).and_then(|s|s.parse::<i64>().ok())
                else {
                    return problem(400, "invalid version id", Some(&path), &c, id);
                };
                let mut p = match setjoin_drive::core::preview_query(
                    &factory,
                    &user_principal,
                    version,
                    operation,
                )
                .await
                {
                    setjoin_pg::CommandOutcome::Committed(p) => p,
                    setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(f))
                        if f.message == "no rows in result set" =>
                    {
                        return problem(404, "version not found", None, &c, id)
                    }
                    out => return result(out, 200, true, &path, &c, id),
                };
                p["manifest"]=if p["status"]=="ready" {match setjoin_drive::core::preview_manifest(&factory,&user_principal,version).await{Ok(v)=>v,Err(e)=>return rejected(&setjoin_pg::Rejection::Statement(e),Some(&path),&c,id)}}else{json!([])};
                if p["status"]=="none" {
                    let Some(request)=crate::jmap::random() else{return problem(500,"database error",None,&c,id)};
                    match setjoin_drive::core::preview_request(&factory,&user_principal,version,request).await {
                        setjoin_pg::CommandOutcome::Committed(v)=>p["status"]=v,out=>return result(out,200,true,&path,&c,id)
                    }
                }
                if p["status"] != "ready" {
                    return typed_problem(
                        404,
                        &format!(
                            "preview rendition not ready (status={})",
                            p["status"].as_str().unwrap_or("")
                        ),
                        "preview-not-ready",
                        None,
                        Some(&path),
                        &c,
                        id,
                    );
                }
                let Some(store) = store else {
                    return problem(503, "storage unavailable", None, &c, id);
                };
                if p["classification"]!="regular" || p["auditReads"]==true {
                    let Some(audit)=crate::jmap::random() else{return problem(500,"database error",None,&c,id)};
                    let Some(space) = p["spaceId"].as_i64() else {
                        return problem(500, "database error", None, &c, id);
                    };
                    match setjoin_drive::core::preview_audit(&factory,&user_principal,space,version,audit).await {setjoin_pg::CommandOutcome::Committed(_)=>{},out=>return result(out,200,false,&path,&c,id)}
                }
                return preview_response(&r, &p, store, &c, id);
            }
            if matches!(r.method().as_str(), "HEAD" | "PUT") && path.starts_with("/drive/chunks/") {
                let raw_sha=segment(&r,3);let sha=raw_sha.as_deref().unwrap_or("");
                if !valid_sha(sha) {
                    return problem(400, "invalid sha256", None, &c, id);
                }
                let Some(space) = query(&r, "space").and_then(|s| s.parse::<i64>().ok()) else {
                    return problem(400, "space query param is required", None, &c, id);
                };
                let (target, epoch) = match upload_binding(&r) {
                    Ok(v) => v,
                    Err(_) => {
                        return problem(
                            400,
                            "target and aclEpoch must be valid decimal integers",
                            None,
                            &c,
                            id,
                        )
                    }
                };
                if r.method() == hyper::Method::PUT {
                    let Some(store) = store else {
                        return problem(503, "storage unavailable", None, &c, id);
                    };
                    let Some(preflight) = crate::jmap::random() else {
                        return problem(500, "upload failed", None, &c, id);
                    };
                    match setjoin_drive::core::upload_authority(
                        &factory,
                        &user_principal,
                        space,
                        target,
                        epoch,
                        preflight,
                    )
                    .await
                    {
                        setjoin_pg::CommandOutcome::Committed(_) => {}
                        out => return result(out, 201, false, &path, &c, id),
                    }
                    let temporary = format!("tmp/upload/{}", crate::jmap::reply::hex(&operation));
                    let bytes = match store.stage_drive_chunk(&temporary,chunk_body(&mut r)).await {
                        Ok(v) => v,
                        Err(status) => {
                            return problem(
                                status,
                                if status == 413 {
                                    "chunk exceeds the 4 MiB limit"
                                } else {
                                    "upload failed"
                                },
                                None,
                                &c,
                                id,
                            )
                        }
                    };
                    use crate::blob_store::ObjectStore;
                    use sha2::{Digest, Sha256};
                    let digest = format!("{:x}", Sha256::digest(&bytes));
                    if digest != sha {
                        let _ = store.remove(&temporary).await;
                        return problem(400, "sha256 mismatch", None, &c, id);
                    }
                    if bytes.is_empty() {
                        let _ = store.remove(&temporary).await;
                        return problem(422, "chunk size must be 1..4194304 bytes", None, &c, id);
                    }
                    let from = temporary.clone();
                    let promoted = store.clone();
                    let out = setjoin_drive::core::commit_chunk(
                        &factory,
                        &user_principal,
                        space,
                        target,
                        epoch,
                        sha,
                        bytes.len() as i32,
                        operation,
                        move |to| async move {
                            promoted.promote(&from, &to).await.map_err(|_| {
                                setjoin_pg::StatementFailure {
                                    sqlstate: None,
                                    hint: None,
                                    message: "drive storage failed".into(),
                                }
                            })
                        },
                    )
                    .await;
                    let _ = store.remove(&temporary).await;
                    if matches!(&out,setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(f))if f.message=="drive storage failed")
                    {
                        return problem(500, "upload failed", None, &c, id);
                    }
                    return result(out, 201, false, &path, &c, id);
                }
                return match setjoin_drive::core::head_chunk(
                    &factory,
                    &user_principal,
                    space,
                    sha,
                    target,
                    epoch,
                    operation,
                )
                .await
                {
                    setjoin_pg::CommandOutcome::Committed(v) if v == true => empty(200, &c, id),
                    setjoin_pg::CommandOutcome::Committed(_) => {
                        problem(404, "chunk not found", None, &c, id)
                    }
                    out => result(out, 200, false, &path, &c, id),
                };
            }
            if r.method() == hyper::Method::DELETE && path.starts_with("/drive/nodes/") {
                let Some(node) = segment(&r,3).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid node id", Some(&path), &c, id);
                };
                return result(
                    setjoin_drive::core::destroy_node(&factory, &user_principal, node, operation)
                        .await,
                    204,
                    false,
                    &path,
                    &c,
                    id,
                );
            }
            if path.ends_with("/restore") {
                if let Err(reply) = name_rate(&factory, &user_principal, &path, &c, &id).await {
                    return reply;
                }
                let Some(node) = segment(&r,3).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid node id", Some(&path), &c, id);
                };
                return result(
                    setjoin_drive::core::restore_node(&factory, &user_principal, node, operation)
                        .await,
                    204,
                    false,
                    &path,
                    &c,
                    id,
                );
            }
            if path.ends_with("/trash") {
                let Some(node) = segment(&r,3).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid node id", Some(&path), &c, id);
                };
                return result(
                    setjoin_drive::core::trash_node(&factory, &user_principal, node, operation)
                        .await,
                    204,
                    false,
                    &path,
                    &c,
                    id,
                );
            }
            if r.method() == hyper::Method::PATCH && path.starts_with("/drive/nodes/") {
                let Some(node) = segment(&r,3).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid node id", Some(&path), &c, id);
                };
                let fields = match raw_body(&mut r).await {
                    Ok(v) => v,
                    Err(_) => return problem(400, "invalid JSON", Some(&path), &c, id),
                };
                if fields.get("newName").is_some() || fields.get("newParentId").is_some() {
                    if let Err(reply) = name_rate(&factory, &user_principal, &path, &c, &id).await {
                        return reply;
                    }
                }
                if fields
                    .get("newName")
                    .is_some_and(|v| !v.is_string() && !v.is_null())
                    || fields
                        .get("newParentId")
                        .is_some_and(|v| v.as_i64().is_none() && !v.is_null())
                {
                    return problem(400, "invalid patch field", Some(&path), &c, id);
                };
                return result(
                    setjoin_drive::core::patch_node(
                        &factory,
                        &user_principal,
                        node,
                        &fields,
                        operation,
                    )
                    .await,
                    204,
                    false,
                    &path,
                    &c,
                    id,
                );
            }
            if path == "/drive/visibility-snapshot" {
                let Some(space) = query(&r, "space")
                    .and_then(|s| s.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return problem(400, "space is required", Some(&path), &c, id);
                };
                let after = match nonnegative_query(&r, "after") {
                    Ok(v) => v.unwrap_or(0),
                    Err(_) => return problem(422, "invalid after", Some(&path), &c, id),
                };
                let epoch = match nonnegative_query(&r, "epoch") {
                    Ok(v) => v,
                    Err(_) => return problem(422, "invalid epoch", Some(&path), &c, id),
                };
                let max = match page_size(&r, 500, 500) {
                    Ok(v) => v,
                    Err(_) => return problem(422, "invalid max", Some(&path), &c, id),
                };
                return result(
                    setjoin_drive::core::visibility_snapshot(
                        &factory,
                        &user_principal,
                        space,
                        after,
                        epoch,
                        max,
                        operation,
                    )
                    .await,
                    200,
                    true,
                    &path,
                    &c,
                    id,
                );
            }
            if path == "/drive/access-invalidations" {
                let Some(space) = query(&r, "space")
                    .and_then(|s| s.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return problem(400, "space is required", Some(&path), &c, id);
                };
                let max = match page_size(&r, 200, 1000) {
                    Ok(v) => v,
                    Err(_) => return problem(422, "invalid max", Some(&path), &c, id),
                };
                let cursor = query(&r, "cursor").filter(|s| !s.trim().is_empty());
                let cursor = match cursor {
                    Some(v) => match parse_uuid(&v) {
                        Some(v) => Some(v),
                        None => return problem(422, "invalid cursor", Some(&path), &c, id),
                    },
                    None => None,
                };
                return result(
                    setjoin_drive::core::access_invalidations(
                        &factory,
                        &user_principal,
                        space,
                        cursor.as_deref(),
                        max,
                        operation,
                    )
                    .await,
                    200,
                    true,
                    &path,
                    &c,
                    id,
                );
            }
            if path == "/drive/changes" {
                let Some(space) = query(&r, "space").and_then(|s| s.parse::<i64>().ok()) else {
                    return problem(400, "space is required", Some(&path), &c, id);
                };
                let Some(since) = query(&r, "since").and_then(|s| s.parse::<i64>().ok()) else {
                    return problem(400, "since is required", Some(&path), &c, id);
                };
                let page = match drive_page_budget(&r) {
                    Ok(page) => page,
                    Err(detail) => return problem(400, detail, Some(&path), &c, id),
                };
                return match (setjoin_drive::core::changes(
                    &factory,
                    &user_principal,
                    space,
                    since,
                    page.map_or(500, |p| p.limit),
                    operation,
                )
                .await, page) {
                    (setjoin_pg::CommandOutcome::Committed(v), _)
                        if v["cannotCalculateChanges"] == true =>
                    {
                        typed_problem(
                            409,
                            "client must resync (since is older than the retained journal)",
                            "cannot-calculate-changes",
                            None,
                            Some(&path),
                            &c,
                            id,
                        )
                    }
                    (setjoin_pg::CommandOutcome::Committed(v), Some(page)) => {
                        bounded_drive_reply(v, "changed", page.max_bytes, &path, &c, id)
                    }
                    (out, _) => result(out, 200, true, &path, &c, id),
                };
            }
            if path == "/drive/nodes" {
                if r.method() == hyper::Method::POST {
                    let body = match body(
                        &mut r,
                        &[
                            ("spaceId", "i"),
                            ("parentId", "i?"),
                            ("kind", "s"),
                            ("name", "s"),
                            ("contentType", "s?"),
                        ],
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(_) => return problem(400, "invalid JSON", Some(&path), &c, id),
                    };
                    if let Err(reply) = name_rate(&factory, &user_principal, &path, &c, &id).await {
                        return reply;
                    }
                    return result(
                        setjoin_drive::core::create_node(
                            &factory,
                            &user_principal,
                            &body,
                            operation,
                        )
                        .await,
                        201,
                        true,
                        &path,
                        &c,
                        id,
                    );
                }

                let raw = query(&r, "ids").unwrap_or_default();
                let raw = raw.trim();
                if raw.is_empty() {
                    return result(
                        setjoin_pg::CommandOutcome::Committed(json!([])),
                        200,
                        true,
                        &path,
                        &c,
                        id,
                    );
                }
                if raw.split(',').count()>500{return typed_problem(422,"too many ids (max 500)","invalid-arguments",Some("BZ141"),Some(&path),&c,id)}
                let ids = raw
                    .split(',')
                    .map(|s| s.trim().parse::<i64>())
                    .collect::<Result<Vec<_>, _>>();
                let ids = match ids {
                    Ok(v) if v.len() <= 500 => v,
                    _ => return typed_problem(422, "invalid id in ids list", "invalid-arguments", Some("BZ141"), Some(&path), &c, id),
                };
                return result(
                    setjoin_drive::core::nodes_meta(&factory, &user_principal, &ids, operation)
                        .await,
                    200,
                    true,
                    &path,
                    &c,
                    id,
                );
            }
            if path.ends_with("/tree") {
                let Some(space) = segment(&r,3).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid space id", Some(&path), &c, id);
                };
                let parent = match query(&r, "parent").filter(|s| !s.is_empty()) {
                    Some(v) => match v.parse::<i64>() {
                        Ok(v) => Some(v),
                        Err(_) => return problem(400, "invalid parent id", Some(&path), &c, id),
                    },
                    None => None,
                };
                let deleted = query(&r, "deleted").as_deref() == Some("1");
                let page = match drive_page_budget(&r) {
                    Ok(page) => page,
                    Err(detail) => return problem(400, detail, Some(&path), &c, id),
                };
                let offset = match query(&r, "offset") {
                    Some(raw) => match raw.parse::<i64>() {
                        Ok(value) if page.is_some() && value >= 0 => value,
                        _ => return problem(400, "invalid folder page offset", Some(&path), &c, id),
                    },
                    None => 0,
                };
                return match (setjoin_drive::core::tree(
                    &factory,
                    &user_principal,
                    space,
                    parent,
                    deleted,
                    page.map(|p| (p.limit, offset)),
                    operation,
                )
                .await, page) {
                    (setjoin_pg::CommandOutcome::Committed(v), _) if v.is_null() => {
                        problem(404, "space not found", Some(&path), &c, id)
                    }
                    (setjoin_pg::CommandOutcome::Committed(v), Some(page)) => {
                        bounded_drive_reply(v, "nodes", page.max_bytes, &path, &c, id)
                    }
                    (out, _) => result(out, 200, true, &path, &c, id),
                };
            }
            if r.method() == hyper::Method::DELETE {
                let Some(space) = segment(&r,3).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid space id", Some(&path), &c, id);
                };
                let Some(user) = segment(&r,5).and_then(|s|s.parse::<i64>().ok()) else {
                    return problem(400, "invalid user id", Some(&path), &c, id);
                };
                match optional_folder(&r) {Ok(Some(folder))=>return result(setjoin_drive::core::folder_revoke(&factory,&user_principal,space,folder,user,operation).await,204,false,&path,&c,id),Err(())=>return problem(400,"invalid folder",Some(&path),&c,id),_=>{}}
                return result(
                    setjoin_drive::core::revoke_member(
                        &factory,
                        &user_principal,
                        space,
                        user,
                        operation,
                    )
                    .await,
                    204,
                    false,
                    &path,
                    &c,
                    id,
                );
            }
            if path.ends_with("/members") {
                let Some(target) = segment(&r,3).and_then(|s|s.parse::<i64>().ok())
                else {
                    return problem(400, "invalid space id", Some(&path), &c, id);
                };
                if r.method() == hyper::Method::POST {
                    let fields = match body(&mut r, &[("userId", "i"), ("role", "s")]).await {
                        Ok(v) if v["userId"].as_i64().is_some_and(|v| v > 0) => v,
                        _ => return problem(400, "invalid JSON", Some(&path), &c, id),
                    };
                    let Some(target_user_id) = fields["userId"].as_i64() else {
                        return problem(400, "invalid JSON", Some(&path), &c, id);
                    };
                    match optional_folder(&r) {Ok(Some(folder))=>return result(setjoin_drive::core::folder_grant(&factory,&user_principal,target,folder,target_user_id,fields["role"].as_str().unwrap_or(""),operation).await,200,true,&path,&c,id),Err(())=>return problem(400,"invalid folder",Some(&path),&c,id),_=>{}}
                    return result(
                        setjoin_drive::core::grant_member(
                            &factory,
                            &user_principal,
                            target,
                            target_user_id,
                            fields["role"].as_str().unwrap_or(""),
                            operation,
                        )
                        .await,
                        200,
                        true,
                        &path,
                        &c,
                        id,
                    );
                }
                return match setjoin_drive::core::members(
                    &factory,
                    &user_principal,
                    target,
                    operation,
                )
                .await
                {
                    setjoin_pg::CommandOutcome::Committed(v)
                        if v.as_array().is_some_and(|v| v.is_empty()) =>
                    {
                        problem(404, "space not found", Some(&path), &c, id)
                    }
                    out => result(out, 200, true, &path, &c, id),
                };
            }
            if r.method() == hyper::Method::PATCH {
                let Some(target) = segment(&r,3).and_then(|s|s.parse::<i64>().ok())
                else {
                    return problem(400, "invalid space id", Some(&path), &c, id);
                };
                let fields = match raw_body(&mut r).await {
                    Ok(v) => v,
                    Err(_) => return problem(400, "invalid JSON", Some(&path), &c, id),
                };
                if !fields.get("classification").is_some() && ["exportPolicy","retentionDays","wormMode","vaultQuotaMb"].iter().any(|k|fields.get(*k).is_some()) {
                    if ["retentionDays","vaultQuotaMb"].iter().any(|k|fields.get(*k).is_some_and(|v|!v.is_null()&&v.as_i64().is_none())) || fields.get("wormMode").is_some_and(|v|!v.is_null()&&!v.is_string()) {return problem(400,"no recognized patch field",Some(&path),&c,id)}
                    return result(setjoin_drive::core::patch_policy(&factory,&user_principal,target,&fields,operation).await,204,false,&path,&c,id)
                }
                if fields.get("classification").is_none() && fields.get("quotaBytes").is_some() {
                    let quota=&fields["quotaBytes"];if !quota.is_null()&&quota.as_i64().is_none(){return problem(400,"no recognized patch field",Some(&path),&c,id)}
                    return result(setjoin_drive::core::patch_quota(&factory,&user_principal,target,quota.as_i64(),operation).await,204,false,&path,&c,id)
                }
                if !fields
                    .get("classification")
                    .is_some_and(|v| v.is_string() || v.is_null())
                {
                    return problem(400, "no recognized patch field", Some(&path), &c, id);
                };
                return result(
                    setjoin_drive::core::patch_classification(
                        &factory,
                        &user_principal,
                        target,
                        fields["classification"].as_str().unwrap_or(""),
                        operation,
                    )
                    .await,
                    204,
                    false,
                    &path,
                    &c,
                    id,
                );
            }
            if r.method() == hyper::Method::POST {
                let body = match body(
                    &mut r,
                    &[
                        ("name", "s"),
                        ("classification", "s"),
                        ("isPersonal", "b"),
                        ("retentionDays", "i?"),
                        ("wormMode", "s?"),
                        ("exportPolicy", "v"),
                    ],
                )
                .await
                {
                    Ok(v) => v,
                    Err(_) => return problem(400, "invalid JSON", Some(&path), &c, id),
                };
                return result(
                    setjoin_drive::core::create_space(&factory, &user_principal, &body, operation)
                        .await,
                    201,
                    true,
                    &path,
                    &c,
                    id,
                );
            }
            if query(&r,"admin").as_deref()==Some("1") {
                let permission=setjoin_drive::core::admin_read_permission(&factory,&user_principal,operation).await;
                match permission {setjoin_pg::CommandOutcome::Committed(v) if v==true=>{},setjoin_pg::CommandOutcome::Committed(_)=>return typed_problem(403,"drive.view required","forbidden",None,Some(&path),&c,id),out=>return result(out,200,true,&path,&c,id)}
                let Ok(admin) = factory.mint_admin_from_authorized(&auth, &client_ip).await else {
                    return typed_problem(403,"drive.view required","forbidden",None,Some(&path),&c,id);
                };
                let Ok(proof) = admin.require_permission("drive.view") else {
                    return typed_problem(403,"drive.view required","forbidden",None,Some(&path),&c,id);
                };
                return match setjoin_drive::core::admin_spaces(&factory,&proof).await{Ok(v)=>result(setjoin_pg::CommandOutcome::Committed(v),200,true,&path,&c,id),Err(_)=>problem(500,"database error",None,&c,id)};
            }
            result(
                setjoin_drive::core::list_spaces(&factory, &user_principal, operation).await,
                200,
                true,
                &path,
                &c,
                id,
            )
            }.await;
            if response.headers().contains_key("content-language") {
                response.headers_mut().insert(
                    "content-language",
                    language.parse().expect("validated locale"),
                );
            }
            response
        })
    }
}
async fn body(r: &mut Request<Body>, fields: &[(&str, &str)]) -> Result<Value, ()> {
    let values = read_fields(r).await?;
    let mut out = serde_json::Map::new();
    for (k, raw) in values.0 {
        if let Some((name, ty)) = fields.iter().find(|(name, _)| **name == k) {
            let v: Value = serde_json::from_str(raw.get()).map_err(|_| ())?;
            if v.is_null() {
                if ty.ends_with('?') || *ty == "v" {
                    out.insert((*name).into(), v);
                } else {
                    return Err(());
                }
                continue;
            }
            if !match ty.trim_end_matches('?') {
                "s" => v.is_string(),
                "i" => v.as_i64().is_some(),
                "b" => v.is_boolean(),
                _ => true,
            } {
                return Err(());
            }
            out.insert((*name).into(), v);
        } else {
            return Err(());
        }
    }
    Ok(Value::Object(out))
}
async fn read_fields(r: &mut Request<Body>) -> Result<Fields, ()> {
    setjoin_http_wire::input::read_json_body(r, 16 << 10).await
}
async fn raw_body(r: &mut Request<Body>) -> Result<Value, ()> {
    let mut out = serde_json::Map::new();
    for (k, raw) in read_fields(r).await?.0 {
        out.insert(k, serde_json::from_str(raw.get()).map_err(|_| ())?);
    }
    Ok(Value::Object(out))
}
#[derive(Copy, Clone)]
struct DrivePageBudget {
    limit: i32,
    max_bytes: usize,
}

fn drive_page_budget(req: &Request<Body>) -> Result<Option<DrivePageBudget>, &'static str> {
    let (limit, max_bytes) = match (query(req, "limit"), query(req, "maxBytes")) {
        (None, None) => return Ok(None),
        (Some(limit), Some(bytes)) => (limit, bytes),
        _ => return Err("limit and maxBytes must be supplied together"),
    };
    let limit = limit
        .parse()
        .ok()
        .filter(|v| (1..=64).contains(v))
        .ok_or("invalid Drive page limit")?;
    let max_bytes = max_bytes
        .parse()
        .ok()
        .filter(|v| (1..=2 * 1024 * 1024).contains(v))
        .ok_or("invalid Drive page byte budget")?;
    Ok(Some(DrivePageBudget { limit, max_bytes }))
}

// The database has already bounded the scanned records and authorized their visibility.
// If the serialized prefix fills the byte allowance, continue from its last visible
// journal row (or, for tree pages, from the emitted row count).
fn bounded_drive_reply(
    page: Value,
    field: &str,
    max_bytes: usize,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match bounded_drive_body(page, field, max_bytes) {
        Ok(body) => crate::jmap::reply::response(body, c.identity.proto, id),
        Err((status, detail)) => problem(status, detail, Some(path), c, id),
    }
}

fn bounded_drive_body(
    mut page: Value,
    field: &str,
    max_bytes: usize,
) -> Result<String, (u16, &'static str)> {
    loop {
        let body = setjoin_http_wire::json_line(&page);
        if body.len() <= max_bytes {
            return Ok(body);
        }
        let Some(rows) = page[field].as_array_mut() else {
            return Err((500, "invalid Drive page"));
        };
        if rows.len() < 2 {
            return Err((413, "next Drive row exceeds remaining page budget"));
        }
        rows.pop();
        if field == "changed" {
            let seq = rows.last().map(|r| r["seq"].clone()).unwrap_or(Value::Null);
            page["newState"] = seq;
        }
        page["hasMore"] = Value::Bool(true);
    }
}

fn result(
    out: setjoin_pg::CommandOutcome<Value, setjoin_pg::StatementFailure>,
    status: u16,
    json_body: bool,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match out {
        setjoin_pg::CommandOutcome::Committed(v) => {
            let mut r = if json_body {
                crate::jmap::reply::response(setjoin_http_wire::json_line(&v), c.identity.proto, id)
            } else {
                empty(status, c, id)
            };
            *r.status_mut() = hyper::StatusCode::from_u16(status)
                .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
            r
        }
        setjoin_pg::CommandOutcome::Unknown { .. } => unknown(c, id),
        setjoin_pg::CommandOutcome::RolledBack(ref e) => rejected(e, Some(path), c, id),
    }
}

fn rejected(
    e: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>,
    path: Option<&str>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let f = match e {
        setjoin_pg::Rejection::Body(f) | setjoin_pg::Rejection::Statement(f) => Some(f),
        _ => None,
    };
    let code = f.and_then(|f| f.sqlstate.as_deref()).unwrap_or("");
    let (status, detail, slug) = match code {
        "BZ139" => (404, "notFound", "not-found"),
        "BZ140" => (403, "forbidden", "forbidden"),
        "BZ141" => (422, "unprocessable", "invalid-arguments"),
        "BZ142" => (409, "conflict", "no-downgrade"),
        "BZ143" => (409, "conflict", "cross-space"),
        "BZ144" => (422, "unprocessable", "chunk-not-proven"),
        "BZ145" => (409, "conflict", "immutable"),
        "BZ146" => (409, "conflict", "invalid-grant"),
        "BZ147" => (409, "conflict", "duplicate-name"),
        "BZ148" => (413, "overQuota", "quota-exceeded"),
        "BZ149" => (423, "conflict", "locked"),
        "BZ150" => (409, "conflict", "branch-error"),
        "BZ260" => (409, "conflict", "name-unavailable"),
        "BZ175" | "BZ215" | "BZ253" => (403, "forbidden", ""),
        "BZ252" => (400, "invalidArguments", ""),
        "BZ254" | "BZ255" | "BZ256" => (409, "conflict", ""),
        _ => (500, "request failed", ""),
    };
    let mut r = problem(status, detail, path, c, id);
    let kind = if slug.is_empty() {
        "about:blank".to_owned()
    } else {
        format!("https://setjoin.com/problems/drive/{slug}")
    };
    let mut p = crate::problem::Problem::new(status, detail)
        .kind(&kind)
        .instance(path.unwrap_or(""));
    // Sync needs BZ254 to retain a rejected upload until it refreshes the ACL epoch.
    let upload_conflict = code == "BZ254" && path.is_some_and(|p| p.starts_with("/drive/chunks/"));
    if !slug.is_empty() || upload_conflict {
        p = p.code(code);
    }
    if code == "BZ149" {
        if let Some(holder) = f
            .and_then(|f| f.hint.as_deref())
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v["holderId"].as_i64())
        {
            p = p.holder_id(holder);
        }
    }
    crate::problem::set_body(&mut r, p.body());
    r
}

fn typed_problem(
    status: u16,
    detail: &str,
    slug: &str,
    code: Option<&str>,
    path: Option<&str>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut r = problem(status, detail, path, c, id);
    let kind = if slug == "forbidden" {
        "https://setjoin.com/errors/forbidden".to_owned()
    } else {
        format!("https://setjoin.com/problems/drive/{slug}")
    };
    let mut p = crate::problem::Problem::new(status, detail)
        .kind(&kind)
        .instance(path.unwrap_or(""));
    if let Some(code) = code {
        p = p.code(code);
    }
    crate::problem::set_body(&mut r, p.body());
    r
}

fn page_size(r: &Request<Body>, fallback: i32, max: i32) -> Result<i32, ()> {
    match query(r, "max") {
        None => Ok(fallback),
        Some(s) if s.trim().is_empty() => Ok(fallback),
        Some(s) => s
            .trim()
            .parse::<i32>()
            .ok()
            .filter(|v| *v > 0 && *v <= max)
            .ok_or(()),
    }
}
use setjoin_contracts::ids::parse_uuid;

fn nonnegative_query(r: &Request<Body>, key: &str) -> Result<Option<i64>, ()> {
    match query(r, key) {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .map(Some)
            .ok_or(()),
    }
}

async fn name_rate(
    factory: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Result<(), Response<Body>> {
    let Some(operation) = crate::jmap::random() else {
        return Err(problem(500, "request failed", Some(path), c, id.into()));
    };
    match setjoin_drive::core::allow_name_mutation(factory, user, operation).await {
        setjoin_pg::CommandOutcome::Committed(v) if v == true => Ok(()),
        setjoin_pg::CommandOutcome::Committed(_) => {
            let mut r = typed_problem(
                429,
                "too many name or placement changes; retry later",
                "mutation-rate-limited",
                None,
                Some(path),
                c,
                id.into(),
            );
            r.headers_mut()
                .insert("retry-after", hyper::header::HeaderValue::from_static("60"));
            Err(r)
        }
        out => Err(result(out, 500, true, path, c, id.into())),
    }
}

fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn upload_binding(r: &Request<Body>) -> Result<(Option<i64>, Option<i64>), ()> {
    let target = query(r, "target").unwrap_or_default();
    let epoch = query(r, "aclEpoch").unwrap_or_default();
    if target.is_empty() && epoch.is_empty() {
        return Ok((None, None));
    }
    let target = target.parse::<i64>().ok().filter(|v| *v > 0).ok_or(())?;
    let epoch = epoch.parse::<i64>().ok().filter(|v| *v >= 0).ok_or(())?;
    Ok((Some(target), Some(epoch)))
}

async fn chunk_body(r: &mut Request<Body>) -> Result<Vec<u8>, u16> {
    setjoin_http_wire::input::read_body(r, 4 << 20)
        .await
        .map_err(|status| if status == 413 { 413 } else { 500 })
}

fn preview_response(
    r: &Request<Body>,
    p: &Value,
    store: Arc<crate::blob_store::S3Store>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let Some(chunks) = p["manifest"].as_array() else {
        return problem(500, "invalid preview manifest", None, c, id);
    };
    let mut size = 0u64;
    for chunk in chunks {
        let Some(chunk_size) = chunk["size"].as_u64() else {
            return problem(500, "invalid preview manifest", None, c, id);
        };
        size = size.saturating_add(chunk_size);
    }
    let range = crate::routes::get_range(r);
    let bounds = if let Some(raw) = range {
        match single_range(raw, size) {
            Some(v) => v,
            None => {
                let mut out = problem(416, "invalid or multipart Range", None, c, id);
                out.headers_mut().insert(
                    "content-disposition",
                    hyper::header::HeaderValue::from_static("inline"),
                );
                out.headers_mut().insert(
                    "accept-ranges",
                    hyper::header::HeaderValue::from_static("bytes"),
                );
                return out;
            }
        }
    } else {
        (0, size.saturating_sub(1))
    };
    let mut requests = Vec::new();
    if size > 0 {
        for (index, chunk) in chunks.iter().enumerate() {
            let first = bounds.0 / (4 * 1024 * 1024);
            let last = bounds.1 / (4 * 1024 * 1024);
            let index = index as u64;
            if index < first || index > last {
                continue;
            }
            let Some(chunk_size) = chunk["size"].as_u64().filter(|n| *n > 0) else {
                return problem(500, "invalid preview manifest", None, c, id);
            };
            let Some(storage_ref) = chunk["storageRef"].as_str() else {
                return problem(500, "invalid preview manifest", None, c, id);
            };
            let lo = if index == first {
                bounds.0 % (4 * 1024 * 1024)
            } else {
                0
            };
            let hi = if index == last {
                bounds.1 - index * 4 * 1024 * 1024
            } else {
                chunk_size - 1
            };
            let fetched = if range.is_some() {
                hi - lo + 1
            } else {
                chunk_size
            };
            requests.push((storage_ref.to_owned(), fetched, range.map(|_| (lo, hi))));
        }
    }
    let stream = futures_util::stream::try_unfold(
        (store, requests, 0usize, None::<Body>),
        |(store, requests, mut index, mut body)| async move {
            loop {
                if let Some(current) = body.as_mut() {
                    match current.frame().await {
                        Some(Ok(frame)) => {
                            return Ok::<_, crate::BoxError>(Some((
                                frame,
                                (store, requests, index, body),
                            )))
                        }
                        Some(Err(e)) => return Err(e),
                        None => body = None,
                    }
                } else {
                    if index >= requests.len() {
                        return Ok(None);
                    }
                    let (key, length, range) = &requests[index];
                    body =
                        Some(store.stream_blob(key, *length, *range).await.map_err(
                            |_| -> crate::BoxError { "preview stream interrupted".into() },
                        )?);
                    index += 1;
                }
            }
        },
    );
    let mut out = crate::jmap::reply::response(String::new(), c.identity.proto, id);
    if r.method() == hyper::Method::GET {
        *out.body_mut() = PreviewStream(std::sync::Mutex::new(Box::pin(stream))).boxed();
    }
    out.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/pdf"),
    );
    out.headers_mut().insert(
        "content-disposition",
        hyper::header::HeaderValue::from_static("inline"),
    );
    out.headers_mut().insert(
        "accept-ranges",
        hyper::header::HeaderValue::from_static("bytes"),
    );
    let length = if range.is_some() {
        *out.status_mut() = hyper::StatusCode::PARTIAL_CONTENT;
        if let Ok(value) = format!("bytes {}-{}/{size}", bounds.0, bounds.1).parse() {
            out.headers_mut().insert("content-range", value);
        }
        bounds.1 - bounds.0 + 1
    } else {
        size
    };
    if let Ok(value) = length.to_string().parse() {
        out.headers_mut().insert("content-length", value);
    }
    out
}
fn single_range(raw: &str, size: u64) -> Option<(u64, u64)> {
    let raw = raw.strip_prefix("bytes=")?;
    if raw.contains(',') {
        return None;
    }
    let (start, end) = raw.split_once('-')?;
    let start = start.parse::<i64>().ok()?;
    if start < 0 || start as u64 >= size {
        return None;
    }
    let end = if end.is_empty() {
        size as i64 - 1
    } else {
        end.parse::<i64>().ok()?
    };
    if end < start {
        return None;
    }
    Some((start as u64, (end as u64).min(size - 1)))
}

type PreviewFrames = std::pin::Pin<
    Box<
        dyn futures_util::Stream<Item = Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>>
            + Send,
    >,
>;
struct PreviewStream(std::sync::Mutex<PreviewFrames>);
impl hyper::body::Body for PreviewStream {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.get_mut()
            .0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .poll_next(cx)
    }
}

fn optional_folder(r: &Request<Body>) -> Result<Option<i64>, ()> {
    query(r, "folder")
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(|_| ()))
        .transpose()
}

fn problem(
    status: u16,
    detail: &str,
    path: Option<&str>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut r = super::problem(status, detail, path, c, id);
    if matches!(status, 413 | 416) {
        let text = crate::problem::Problem::new(status, detail)
            .instance(path.unwrap_or(""))
            .body();
        crate::problem::set_body(&mut r, text);
    }
    r
}

fn segment(r: &Request<Body>, index: usize) -> Option<String> {
    let raw = r.uri().path().strip_prefix("/api")?.split('/').nth(index)?;
    String::from_utf8(crate::routes::unescape(raw)).ok()
}

#[cfg(test)]
mod response_projection {
    use crate::response_projection::*;
    use serde_json::json;
    use setjoin_pg::{CommandOutcome, Rejection};

    #[tokio::test]
    async fn preview_ignores_range_on_head_only() -> Result<(), crate::BoxError> {
        use hyper::body::Body as _;
        use hyper::{Method, Request, StatusCode};

        let store = std::sync::Arc::new(crate::blob_store::S3Store::new(
            "https://storage.invalid",
            "preview",
            "fixture",
            "fixture",
        )?);
        let preview = json!({"manifest":[{"storageRef":"part","size":8}]});
        let reply = |method: Method, range: &'static str| {
            let mut request = Request::new(crate::Body::default());
            *request.method_mut() = method;
            request
                .headers_mut()
                .insert("range", hyper::header::HeaderValue::from_static(range));
            super::preview_response(
                &request,
                &preview,
                store.clone(),
                &context(),
                REQUEST_ID.into(),
            )
        };
        for range in ["bytes=2-3", "bytes=9-"] {
            let head = reply(Method::HEAD, range);
            assert_eq!(head.status(), StatusCode::OK);
            assert_eq!(head.headers()["content-length"], "8");
            assert!(!head.headers().contains_key("content-range"));
            assert!(head.body().is_end_stream());
        }
        let get = reply(Method::GET, "bytes=2-3");
        assert_eq!(get.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(get.headers()["content-range"], "bytes 2-3/8");
        assert_eq!(get.headers()["content-length"], "2");
        assert_eq!(
            reply(Method::GET, "bytes=9-").status(),
            StatusCode::RANGE_NOT_SATISFIABLE
        );
        Ok(())
    }

    #[tokio::test]
    async fn chunk_upload_preserves_the_acl_retry_code() {
        let ctx = context();
        let path = "/drive/chunks/abc";
        for rejection in [
            Rejection::Statement(failure("BZ254")),
            Rejection::Body(failure("BZ254")),
        ] {
            let reply = super::result(
                CommandOutcome::RolledBack(rejection),
                201,
                false,
                path,
                &ctx,
                REQUEST_ID.into(),
            );
            let fields = json!({"code": "BZ254"});
            assert_problem(reply, 409, "conflict", path, Some("en"), fields).await;
        }
    }

    #[tokio::test]
    async fn other_acl_conflicts_keep_their_generic_response() {
        let ctx = context();
        for (path, code) in [
            ("/drive/visibility-snapshot", "BZ254"),
            ("/drive/chunks/abc", "BZ255"),
            ("/drive/chunks/abc", "BZ256"),
        ] {
            let rejection = Rejection::Statement(failure(code));
            let reply = super::rejected(&rejection, Some(path), &ctx, REQUEST_ID.into());
            assert_problem(reply, 409, "conflict", path, Some("en"), json!({})).await;
        }
    }
}

#[cfg(test)]
mod drive_page_tests {
    use super::bounded_drive_body;
    use serde_json::{json, Value};

    #[tokio::test]
    async fn chunk_upload_distinguishes_overflow_from_a_broken_stream() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, StreamBody};
        use hyper::{body::Frame, Request};

        let read = |last: Result<Frame<Bytes>, crate::BoxError>| async move {
            let frames = [
                Ok(Frame::data(Bytes::from(vec![0; 4 << 20]))),
                Ok(Frame::trailers(hyper::HeaderMap::new())),
                last,
            ];
            let body = StreamBody::new(futures_util::stream::iter(frames)).boxed();
            super::chunk_body(&mut Request::new(body)).await
        };
        assert_eq!(
            read(Ok(Frame::data(Bytes::new()))).await.unwrap().len(),
            4 << 20
        );
        assert_eq!(
            read(Ok(Frame::data(Bytes::from_static(b"x")))).await,
            Err(413)
        );
        assert_eq!(read(Err("broken chunk".into())).await, Err(500));
    }

    #[test]
    fn clipped_drive_change_page_resumes_at_the_last_emitted_sequence() {
        let prefix = json!({"newState":"9","changed":[{"seq":"9","op":"rename"}],"hasMore":true});
        let bytes = setjoin_http_wire::json_line(&prefix).len();
        let mut result = prefix.clone();
        result["newState"] = json!("13");
        result["hasMore"] = json!(false);
        result["changed"]
            .as_array_mut()
            .unwrap()
            .push(json!({"seq":"12","op":"trash"}));
        let wire = bounded_drive_body(result, "changed", bytes).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&wire).unwrap(), prefix);
        assert!(wire.len() <= bytes);
    }

    #[test]
    fn clipped_drive_tree_keeps_head_and_refuses_an_indivisible_row() {
        let prefix = json!({"head":"14","nodes":[{"name":"<設計>"}],"hasMore":true});
        let bytes = setjoin_http_wire::json_line(&prefix).len();
        let mut result = prefix.clone();
        result["nodes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"next"}));
        let wire = bounded_drive_body(result.clone(), "nodes", bytes).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&wire).unwrap(), prefix);
        assert_eq!(bounded_drive_body(result, "nodes", 1).unwrap_err().0, 413);
        assert_eq!(
            bounded_drive_body(json!({"nodes": "not-array"}), "nodes", 1)
                .unwrap_err()
                .0,
            500
        );
    }

    #[test]
    fn drive_page_budget_validates_limit_and_byte_bounds() {
        let mk = |uri: &str| {
            super::Request::builder()
                .uri(uri)
                .body(crate::Body::default())
                .unwrap()
        };
        assert!(super::drive_page_budget(&mk("/api/drive/changes"))
            .unwrap()
            .is_none());
        assert!(super::drive_page_budget(&mk("/api/drive/changes?limit=2")).is_err());
        assert!(super::drive_page_budget(&mk("/api/drive/changes?limit=0&maxBytes=100")).is_err());
        assert!(super::drive_page_budget(&mk("/api/drive/changes?limit=2&maxBytes=0")).is_err());
        let ok = super::drive_page_budget(&mk("/api/drive/changes?limit=2&maxBytes=1024"))
            .unwrap()
            .unwrap();
        assert_eq!((ok.limit, ok.max_bytes), (2, 1024));
    }
}
