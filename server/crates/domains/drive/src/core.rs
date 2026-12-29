//! F14 core statements. The caller identity is always the sealed principal.
use super::*;

fn decode(rows: &[Row]) -> Result<Value, StatementFailure> {
    let raw: String = rows
        .first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(|| StatementFailure {
            sqlstate: None,
            hint: None,
            message: "no rows in result set".into(),
        })?;
    serde_json::from_str(&raw).map_err(|_| StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid Drive projection".into(),
    })
}

fn decode_void(rows: &[Row]) -> Result<Value, StatementFailure> {
    if rows.is_empty() {
        return Err(StatementFailure {
            sqlstate: None,
            hint: None,
            message: "no rows in result set".into(),
        });
    }
    Ok(Value::Null)
}

async fn write_json(
    factory: &TxFactory,
    user: &UserPrincipal,
    name: &'static str,
    contract: &'static SqlContract,
    values: &[&(dyn ToSql + Sync)],
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let env = user_envelope(user.user(), user.generation(), operation, name.as_bytes());
    factory
        .run_user_write_contract_pipelined(user, &env, deadline(), contract, values, |rows| {
            decode(&rows)
        })
        .await
}

async fn write_void(
    factory: &TxFactory,
    user: &UserPrincipal,
    name: &'static str,
    contract: &'static SqlContract,
    values: &[&(dyn ToSql + Sync)],
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let env = user_envelope(user.user(), user.generation(), operation, name.as_bytes());
    factory
        .run_user_write_contract_pipelined(user, &env, deadline(), contract, values, |rows| {
            decode_void(&rows)
        })
        .await
}

pub async fn list_spaces(
    factory: &TxFactory,
    user: &UserPrincipal,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_list_spaces",
        &sql::LIST_SPACES,
        &[&actor],
        operation,
    )
    .await
}

fn validate_space_policy(body: &Value) -> Result<(), StatementFailure> {
    if !body.is_object()
        || (!body["isPersonal"].is_null() && !body["isPersonal"].is_boolean())
        || ["classification", "wormMode"]
            .iter()
            .any(|&key| !body[key].is_null() && !body[key].is_string())
        || ["retentionDays", "vaultQuotaMb"].iter().any(|&key| {
            !body[key].is_null() && body[key].as_i64().is_none_or(|n| i32::try_from(n).is_err())
        })
    {
        return Err(StatementFailure {
            sqlstate: Some("BZ252".into()),
            hint: None,
            message: "invalid Drive space policy".into(),
        });
    }
    Ok(())
}

pub async fn create_space(
    factory: &TxFactory,
    user: &UserPrincipal,
    body: &Value,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    if let Err(error) = validate_space_policy(body) {
        return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(error));
    }
    let actor = user.user().get();
    let name = body["name"].as_str().unwrap_or("");
    let classification = body["classification"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("regular");
    let personal = body["isPersonal"].as_bool().unwrap_or(false);
    let retention = body["retentionDays"].as_i64();
    let worm = body["wormMode"].as_str();
    let policy = body.get("exportPolicy").unwrap_or(&json!({})).to_string();
    write_json(
        factory,
        user,
        "drive_space_create",
        &sql::CREATE_SPACE,
        &[
            &actor,
            &name,
            &classification,
            &personal,
            &retention,
            &worm,
            &policy,
        ],
        operation,
    )
    .await
}

pub async fn patch_classification(
    factory: &TxFactory,
    user: &UserPrincipal,
    target: i64,
    value: &str,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_space_set_classification",
        &sql::PATCH_CLASSIFICATION,
        &[&actor, &target, &value],
        operation,
    )
    .await
}

pub async fn patch_policy(
    factory: &TxFactory,
    user: &UserPrincipal,
    target: i64,
    body: &Value,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    if let Err(error) = validate_space_policy(body) {
        return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(error));
    }
    let actor = user.user().get();
    let policy = body.get("exportPolicy").unwrap_or(&json!({})).to_string();
    let retention = body["retentionDays"].as_i64();
    let worm = body["wormMode"].as_str();
    let vault = body["vaultQuotaMb"].as_i64();
    write_void(
        factory,
        user,
        "drive_space_set_policy",
        &sql::PATCH_POLICY,
        &[&actor, &target, &policy, &retention, &worm, &vault],
        operation,
    )
    .await
}

pub async fn members(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_members",
        &sql::SPACE_MEMBERS,
        &[&actor, &space],
        operation,
    )
    .await
}

pub async fn grant_member(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    grantee: i64,
    role: &str,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_member_grant",
        &sql::GRANT_MEMBER,
        &[&actor, &space, &grantee, &role],
        operation,
    )
    .await
}

pub async fn revoke_member(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    grantee: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_member_revoke",
        &sql::REVOKE_MEMBER,
        &[&actor, &space, &grantee],
        operation,
    )
    .await
}

pub async fn tree(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    parent: Option<i64>,
    deleted: bool,
    page: Option<(i32, i64)>,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_tree",
        &sql::SPACE_TREE,
        &[
            &actor,
            &space,
            &parent,
            &deleted,
            &page.map(|(limit, _)| limit),
            &page.map_or(0, |(_, offset)| offset),
        ],
        operation,
    )
    .await
}

pub async fn nodes_meta(
    factory: &TxFactory,
    user: &UserPrincipal,
    ids: &[i64],
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    let ids = ids.to_vec();
    write_json(
        factory,
        user,
        "drive_nodes_meta",
        &sql::NODES_META,
        &[&actor, &ids],
        operation,
    )
    .await
}

pub async fn changes(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    since: i64,
    limit: i32,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_changes",
        &sql::CHANGES,
        &[&actor, &space, &since, &limit],
        operation,
    )
    .await
}

pub async fn access_invalidations(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    cursor: Option<&str>,
    max: i32,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_access_invalidations",
        &sql::ACCESS_INVALIDATIONS,
        &[&actor, &space, &cursor, &max],
        operation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn visibility_snapshot(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    after: i64,
    epoch: Option<i64>,
    max: i32,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_visibility_snapshot",
        &sql::VISIBILITY_SNAPSHOT,
        &[&actor, &space, &after, &epoch, &max],
        operation,
    )
    .await
}

pub async fn allow_name_mutation(
    factory: &TxFactory,
    user: &UserPrincipal,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_name_mutation_rate",
        &sql::ALLOW_NAME_MUTATION,
        &[&actor],
        operation,
    )
    .await
}

fn parent_id(value: &Value) -> Result<Option<i64>, StatementFailure> {
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_i64()
        .filter(|id| *id > 0)
        .map(Some)
        .ok_or_else(|| StatementFailure {
            sqlstate: Some("BZ252".into()),
            hint: None,
            message: "invalid Drive parent ID".into(),
        })
}

pub async fn create_node(
    factory: &TxFactory,
    user: &UserPrincipal,
    body: &Value,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    let space = body["spaceId"].as_i64().unwrap_or(0);
    let parent = match parent_id(&body["parentId"]) {
        Ok(parent) => parent,
        Err(error) => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(error)),
    };
    let kind = body["kind"].as_str().unwrap_or("");
    let name = body["name"].as_str().unwrap_or("");
    let content = body["contentType"].as_str();
    write_json(
        factory,
        user,
        "drive_node_create",
        &sql::CREATE_NODE,
        &[&actor, &space, &parent, &kind, &name, &content],
        operation,
    )
    .await
}

pub async fn patch_node(
    factory: &TxFactory,
    user: &UserPrincipal,
    node: i64,
    fields: &Value,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    let rename = fields.get("newName").is_some();
    let name = fields["newName"].as_str().unwrap_or("");
    let moving = fields.get("newParentId").is_some();
    let parent = match parent_id(&fields["newParentId"]) {
        Ok(parent) => parent,
        Err(error) => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(error)),
    };
    write_void(
        factory,
        user,
        "drive_rust_node_patch",
        &sql::PATCH_NODE,
        &[&actor, &node, &rename, &name, &moving, &parent],
        operation,
    )
    .await
}

pub async fn trash_node(
    factory: &TxFactory,
    user: &UserPrincipal,
    node: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_node_trash",
        &sql::TRASH_NODE,
        &[&actor, &node],
        operation,
    )
    .await
}

pub async fn restore_node(
    factory: &TxFactory,
    user: &UserPrincipal,
    node: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_node_restore",
        &sql::RESTORE_NODE,
        &[&actor, &node],
        operation,
    )
    .await
}

pub async fn destroy_node(
    factory: &TxFactory,
    user: &UserPrincipal,
    node: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_node_destroy",
        &sql::DESTROY_NODE,
        &[&actor, &node],
        operation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn head_chunk(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    sha: &str,
    target: Option<i64>,
    epoch: Option<i64>,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_head_chunk",
        &sql::HEAD_CHUNK,
        &[&actor, &space, &sha, &target, &epoch],
        operation,
    )
    .await
}

fn upload_binding(
    target: Option<i64>,
    epoch: Option<i64>,
) -> Result<Option<(i64, i64)>, StatementFailure> {
    match (target, epoch) {
        (None, None) => Ok(None),
        (Some(node), Some(epoch)) => Ok(Some((node, epoch))),
        _ => Err(upload_binding_conflict()),
    }
}

pub async fn upload_authority(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    target: Option<i64>,
    epoch: Option<i64>,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    let binding = match upload_binding(target, epoch) {
        Ok(binding) => binding,
        Err(error) => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(error)),
    };
    if let Some((target, epoch)) = binding {
        write_json(
            factory,
            user,
            "drive_upload_authority",
            &sql::UPLOAD_AUTHORITY_BOUND,
            &[&actor, &space, &target, &epoch],
            operation,
        )
        .await
    } else {
        write_json(
            factory,
            user,
            "drive_upload_authority",
            &sql::UPLOAD_AUTHORITY_UNBOUND,
            &[&actor, &space],
            operation,
        )
        .await
    }
}

fn upload_binding_conflict() -> StatementFailure {
    StatementFailure {
        sqlstate: Some("BZ254".into()),
        hint: None,
        message: "ACL upload binding is stale or forbidden".into(),
    }
}

#[cfg(test)]
async fn locked_upload_binding<R>(
    mut query: impl AsyncFnMut(&'static SqlContract) -> Result<Vec<R>, StatementFailure>,
) -> Result<Vec<R>, StatementFailure> {
    if query(&sql::CHUNK_BOUND_TREE_LOCK).await?.len() != 1 {
        return Err(upload_binding_conflict());
    }
    // A classification or ACL change may have committed while we waited.
    let rows = query(&sql::CHUNK_BOUND_UPLOAD).await?;
    if rows.len() != 1 {
        return Err(upload_binding_conflict());
    }
    Ok(rows)
}

fn chunk_scope(rows: &[Row]) -> Option<String> {
    let [row] = rows else { return None };
    row.try_get(0).ok()
}

fn verify_registered_scope(
    promoted: &str,
    registered: Option<&str>,
) -> Result<(), StatementFailure> {
    if registered != Some(promoted) {
        return Err(StatementFailure {
            sqlstate: None,
            hint: None,
            message: "Drive chunk registration scope mismatch".into(),
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn commit_chunk<F, Fut>(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    target: Option<i64>,
    epoch: Option<i64>,
    sha: &str,
    size: i32,
    operation: [u8; 16],
    promote: F,
) -> CommandOutcome<Value, StatementFailure>
where
    F: FnOnce(String) -> Fut + Send,
    Fut: std::future::Future<Output = Result<(), StatementFailure>> + Send,
{
    let actor = user.user().get();
    let env = user_envelope(user.user(), user.generation(), operation, sha.as_bytes());
    factory
        .run_user_effect_write(user, &env, deadline(), async move |tx| {
            let binding = upload_binding(target, epoch)?;
            let rows = if let Some((target, epoch)) = binding {
                if tx
                    .query_contract(
                        &sql::CHUNK_BOUND_TREE_LOCK,
                        &[&actor, &space, &target, &epoch],
                    )
                    .await?
                    .len()
                    != 1
                {
                    return Err(upload_binding_conflict());
                }
                // A classification or ACL change may have committed while we waited.
                let rows = tx
                    .query_contract(&sql::CHUNK_BOUND_UPLOAD, &[&actor, &space, &target, &epoch])
                    .await?;
                if rows.len() != 1 {
                    return Err(upload_binding_conflict());
                }
                rows
            } else {
                tx.query_contract(&sql::CHUNK_UPLOAD_REQUIRE, &[&actor, &space])
                    .await?
            };
            let scope = chunk_scope(&rows).ok_or_else(|| StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid Drive chunk scope".into(),
            })?;
            tx.query_contract(&sql::CHUNK_ADVISORY_LOCK, &[&scope, &sha])
                .await?;
            promote(format!("drive/{scope}/{sha}")).await?;
            if let Some((target, epoch)) = binding {
                let registered = tx
                    .query_contract(
                        &sql::CHUNK_REGISTER_BOUND,
                        &[&actor, &space, &target, &epoch, &sha, &size],
                    )
                    .await?;
                verify_registered_scope(&scope, chunk_scope(&registered).as_deref())?;
            } else {
                tx.query_contract(&sql::CHUNK_REGISTER, &[&actor, &space, &sha, &size])
                    .await?;
            }
            Ok(Value::Null)
        })
        .await
}

pub async fn preview_query(
    factory: &TxFactory,
    user: &UserPrincipal,
    version: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    let env = user_envelope(
        user.user(),
        user.generation(),
        operation,
        b"drive_preview_query",
    );
    factory
        .run_user_effect_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(&sql::PREVIEW_QUERY, &[&actor, &version])
                .await?;
            decode(&rows)
        })
        .await
}

pub async fn preview_request(
    factory: &TxFactory,
    user: &UserPrincipal,
    version: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_preview_request",
        &sql::PREVIEW_REQUEST,
        &[&actor, &version],
        operation,
    )
    .await
}

pub async fn preview_audit(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    version: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_rust_preview_audit",
        &sql::PREVIEW_AUDIT,
        &[&actor, &space, &version],
        operation,
    )
    .await
}

pub async fn patch_quota(
    factory: &TxFactory,
    user: &UserPrincipal,
    target: i64,
    quota: Option<i64>,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_space_set_quota",
        &sql::PATCH_QUOTA,
        &[&actor, &target, &quota],
        operation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn folder_grant(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    folder: i64,
    grantee: i64,
    role: &str,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_folder_member_grant",
        &sql::FOLDER_GRANT,
        &[&actor, &space, &folder, &grantee, &role],
        operation,
    )
    .await
}

pub async fn folder_revoke(
    factory: &TxFactory,
    user: &UserPrincipal,
    space: i64,
    folder: i64,
    grantee: i64,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_void(
        factory,
        user,
        "drive_folder_member_revoke",
        &sql::FOLDER_REVOKE,
        &[&actor, &space, &folder, &grantee],
        operation,
    )
    .await
}

pub async fn admin_read_permission(
    factory: &TxFactory,
    user: &UserPrincipal,
    operation: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    write_json(
        factory,
        user,
        "drive_admin_read_permission",
        &sql::ADMIN_READ_PERMISSION,
        &[&actor],
        operation,
    )
    .await
}

/// Cross-tenant admin spaces metadata read, gated on live `drive.view` proof.
pub async fn admin_spaces(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
) -> Result<Value, StatementFailure> {
    let domain = proof.enforced_domain_scope();
    let rows = factory
        .run_admin_read_contract(proof, &sql::ADMIN_SPACES, &[&domain])
        .await?;
    let mut out: Vec<Value> = rows
        .iter()
        .map(|r| {
            let raw = r.try_get::<_, String>(0).map_err(|_| StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid admin spaces JSON".into(),
            })?;
            serde_json::from_str(&raw).map_err(|_| StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid admin spaces JSON".into(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if out.iter().all(|s| s["classification"] == "regular") {
        return Ok(Value::Array(out));
    }
    let actor = proof.actor().get();
    let rows = factory
        .run_admin_read_contract(proof, &sql::ADMIN_WORM_PENDING, &[&actor])
        .await?;
    let invalid = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid Drive pending retention counts".into(),
    };
    if rows.len() != 1 {
        return Err(invalid());
    }
    let pending = decode(&rows)?;
    let mut counts = std::collections::BTreeMap::new();
    for row in pending.as_array().ok_or_else(invalid)? {
        let space = row["spaceId"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        let count = row["pending"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        if counts.insert(space, count).is_some() {
            return Err(invalid());
        }
    }
    for space in &mut out {
        let id = space["id"].as_i64().ok_or_else(invalid)?;
        if let Some(count) = counts.get(&id) {
            space["wormPending"] = json!(count);
        }
    }
    Ok(Value::Array(out))
}

/// Go reads the manifest in a fresh transaction after metadata admission.
pub async fn preview_manifest(
    factory: &TxFactory,
    user: &UserPrincipal,
    version: i64,
) -> Result<Value, StatementFailure> {
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &sql::PREVIEW_MANIFEST, &[&version, &actor])
        .await?;
    decode(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_space_policy_values_cannot_fall_back_to_defaults() {
        assert!(validate_space_policy(&json!({})).is_ok());
        assert!(validate_space_policy(&json!({
            "isPersonal": false, "classification": "gxp", "wormMode": "compliance",
            "retentionDays": 30, "vaultQuotaMb": null
        }))
        .is_ok());
        for bad in [
            json!({"isPersonal": "true"}),
            json!({"isPersonal": 1}),
            json!({"classification": ["gxp"]}),
            json!({"wormMode": true}),
            json!({"retentionDays": 1.5}),
            json!({"retentionDays": u64::MAX}),
            json!({"vaultQuotaMb": "100"}),
            json!({"vaultQuotaMb": i64::from(i32::MAX) + 1}),
        ] {
            let error = validate_space_policy(&bad).unwrap_err();
            assert_eq!(error.sqlstate.as_deref(), Some("BZ252"));
        }
    }

    #[test]
    fn malformed_parent_ids_cannot_select_the_space_root() {
        assert!(matches!(parent_id(&json!({})["parentId"]), Ok(None)));
        assert!(matches!(parent_id(&Value::Null), Ok(None)));
        assert!(matches!(parent_id(&json!(42)), Ok(Some(42))));
        for bad in [
            json!("42"),
            json!(false),
            json!(1.5),
            json!(u64::MAX),
            json!(0),
            json!(-1),
        ] {
            let error = parent_id(&bad).unwrap_err();
            assert_eq!(error.sqlstate.as_deref(), Some("BZ252"));
        }
    }

    #[test]
    fn partial_acl_binding_never_selects_unbound_upload() {
        assert!(matches!(upload_binding(None, None), Ok(None)));
        assert!(matches!(
            upload_binding(Some(42), Some(0)),
            Ok(Some((42, 0)))
        ));
        for (target, epoch) in [(Some(42), None), (None, Some(9))] {
            let error = upload_binding(target, epoch).unwrap_err();
            assert_eq!(error.sqlstate.as_deref(), Some("BZ254"));
        }
    }

    #[tokio::test]
    async fn bound_upload_uses_classification_committed_during_tree_lock_wait() {
        let mut scope = "g";
        let rows = locked_upload_binding(async |contract| {
            if contract.id == sql::CHUNK_BOUND_TREE_LOCK.id {
                assert!(contract.sql.contains("drive_tree_lock(s.id)"));
                assert!(!contract.sql.contains("classification"));
                // The competing classifier commits before releasing the tree lock.
                scope = "s42";
                return Ok(vec![""]);
            }
            assert_eq!(contract.id, sql::CHUNK_BOUND_UPLOAD.id);
            assert!(!contract.sql.contains("drive_tree_lock"));
            assert!(contract.sql.contains("s.classification"));
            assert!(contract.sql.contains("g.epoch=$4"));
            assert!(contract
                .sql
                .contains("drive_runtime_has_node_capability($1,n.id"));
            Ok(vec![scope])
        })
        .await;
        assert_eq!(rows, Ok(vec!["s42"]));
    }

    #[tokio::test]
    async fn bound_upload_rejects_missing_lock_or_revoked_binding() {
        for missing in [sql::CHUNK_BOUND_TREE_LOCK.id, sql::CHUNK_BOUND_UPLOAD.id] {
            let result = locked_upload_binding(async |contract| {
                if contract.id == missing {
                    return Ok(vec![]);
                }
                assert_eq!(contract.id, sql::CHUNK_BOUND_TREE_LOCK.id);
                Ok(vec![()])
            })
            .await;
            assert_eq!(result.unwrap_err().sqlstate.as_deref(), Some("BZ254"));
        }
    }

    #[test]
    fn registration_must_confirm_the_promoted_scope() {
        assert!(verify_registered_scope("g", Some("g")).is_ok());
        assert!(verify_registered_scope("s42", Some("s42")).is_ok());
        assert!(verify_registered_scope("g", Some("s42")).is_err());
        assert!(verify_registered_scope("s42", Some("g")).is_err());
        assert!(verify_registered_scope("s42", Some("s43")).is_err());
        assert!(verify_registered_scope("s42", chunk_scope(&[]).as_deref()).is_err());
    }
}
