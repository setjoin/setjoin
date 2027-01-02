//! Compliance (F04), foundation dependencies only. See DOX.md.
#![forbid(unsafe_code)]
pub mod archive_retention_export_guard;
pub mod archive_stub_resolver;
pub mod audit;
pub mod audit_export_hmac_guard;
pub mod audit_hash_chain;
pub mod audit_hash_chain_guard;
pub mod audit_log_tamper_fence_guard;
pub mod audit_seal_guard;
pub mod audit_search_scope_guard;
pub mod auto_expand_archive;
pub mod case_export_scope_guard;
pub mod chat;
pub mod chat_export;
pub mod collab_case_hold;
pub mod compliance_archive_export_pin_guard;
pub mod compliance_archive_legal_tag_guard;
pub mod compliance_archive_purge_ban_guard;
pub mod compliance_audit_export_sign_guard;
pub mod compliance_audit_tamper_seal_guard;
pub mod compliance_auto_label_pin_guard;
pub mod compliance_disposition_quorum_guard;
pub mod compliance_dlp_override_audit_guard;
pub mod compliance_dlp_regex_cost_guard;
pub mod compliance_edisc_export_cap_guard;
pub mod compliance_edisc_hold_sync_guard;
pub mod compliance_export_watermark_guard;
pub mod compliance_hold_expiry_lock_guard;
pub mod compliance_hold_notice_ack_guard;
pub mod compliance_hold_notice_pin_guard;
pub mod compliance_immutable_audit_gap_guard;
pub mod compliance_journal_drop_ban_guard;
pub mod compliance_journal_encrypt_guard;
pub mod compliance_journal_ndr_pin_guard;
pub mod compliance_journal_wrap_pin_guard;
pub mod compliance_lit_hold_quota_guard;
pub mod compliance_litigation_export_ack_guard;
pub mod compliance_pst_import_pin_guard;
pub mod compliance_retention_label_guard;
pub mod compliance_retention_lock_pin_guard;
pub mod compliance_search_term_cap_guard;
pub mod compliance_supervision_sample_guard;
pub mod content;
pub mod custodian_bundle;
pub mod custodian_hold_matrix;
pub mod custody_transfer_receipt;
pub mod discovery_scope_cap;
pub mod disposition_review_flow;
pub mod dlp_exchange_policy;
pub mod dlp_policy_tip_guard;
pub mod dlp_rule_priority_guard;
pub mod dlp_sensitive_type_cap_guard;
pub mod ediscovery_bundle_verify;
pub mod ediscovery_export_cap_guard;
pub mod ediscovery_export_hash_guard;
pub mod ediscovery_export_manifest;
pub mod ediscovery_hold;
pub mod ediscovery_hold_cap;
pub mod ediscovery_hold_cap_guard;
pub mod ediscovery_hold_scope_cap_guard;
pub mod ediscovery_query_cost_guard;
pub mod ediscovery_search_scope_guard;
pub mod exchange_governance_engine;
pub mod export;
pub mod export_chain_guard;
pub mod export_throttle_plan;
pub mod hold_audit_chain;
pub mod hold_expiry_alerts;
pub mod hold_notice_ack_guard;
pub mod hold_quota_audit;
pub mod hold_quota_guard;
pub mod hold_scope_resolver;
pub mod interop_evidence_guard;
pub mod journal_delivery_policy;
pub mod journal_envelope_guard;
pub mod journal_recipient_cap_guard;
pub mod journal_rule;
pub mod journal_rule_scope_guard;
pub mod journal_wrap_envelope;
pub mod journal_wrap_policy;
pub mod journal_wrap_size_guard;
pub mod kql;
pub mod litigation_hold_release_guard;
pub mod mail_retention_review;
pub mod mailbox_audit_log;
pub mod mailbox_audit_query;
pub mod mrm_retention_tags;
pub mod redaction_log_verifier;
pub mod retention;
pub mod retention_delete_block_guard;
pub mod retention_hold_override_guard;
pub mod retention_label_cascade;
pub mod retention_label_conflict_guard;
pub mod retention_lock_plan;
pub mod retention_lock_policy_guard;
pub mod retention_mrm;
pub mod retention_tag_hierarchy_guard;
pub mod search;
pub mod sql;
pub mod supervision_policy;
pub mod supervision_policy_cap_guard;
pub mod supervision_queue_cap;
pub mod supervision_workflow;

pub use sql::SQL_CONTRACTS;

use serde_json::json;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

pub const FAMILY: &str = "F04";

/// Any one of these permissions admits the Mail console.
pub const MAIL_CONSOLE: [&str; 5] = [
    "domains.read",
    "queue.read",
    "reports.read",
    "mail.pipeline",
    "mail.security",
];

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid compliance result".into(),
    }
}

pub(crate) fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

pub(crate) fn envelope(
    actor: ActorId,
    generation: Generation,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

/// Write a best-effort audit for denied console access.
pub async fn console_denied(
    factory: &TxFactory,
    user: &UserPrincipal,
    path: &str,
    permission: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let before = json!({
        "actor": user.audit_meta().email,
        "target": path,
        "missingPermission": permission
    })
    .to_string();
    let env = envelope(user.user(), user.generation(), operation, &before);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CONSOLE_DENIED,
            &[&before, &path],
            |rows| {
                if rows.len() == 1 {
                    Ok(())
                } else {
                    Err(invalid())
                }
            },
        )
        .await
}

fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

pub fn finish(text: String) -> String {
    text + "\n"
}

fn case_json(r: &Row) -> Result<String, StatementFailure> {
    let id: i64 = r.try_get(0).map_err(|_| invalid())?;
    let name: String = r.try_get(1).map_err(|_| invalid())?;
    let description: String = r
        .try_get::<_, Option<String>>(2)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    let status: String = r.try_get(3).map_err(|_| invalid())?;
    let user: i64 = r.try_get(4).map_err(|_| invalid())?;
    let closed: Option<String> = r.try_get(5).map_err(|_| invalid())?;
    let closer: Option<i64> = r.try_get(6).map_err(|_| invalid())?;
    let created: String = r.try_get(7).map_err(|_| invalid())?;
    let updated: String = r.try_get(8).map_err(|_| invalid())?;
    let count: i64 = r.try_get(9).map_err(|_| invalid())?;
    Ok(format!(
        "{{\"id\":{id},\"name\":{}{description},\"status\":{},\"createdBy\":{user}{closed}{closer},\"searchCount\":{count},\"createdAt\":{},\"updatedAt\":{}}}",
        quote(&name),
        quote(&status),
        quote(&created),
        quote(&updated),
        description = if description.is_empty() {
            String::new()
        } else {
            format!(",\"description\":{}", quote(&description))
        },
        closed = closed
            .map(|s| format!(",\"closedAt\":{}", quote(&s)))
            .unwrap_or_default(),
        closer = closer
            .map(|i| format!(",\"closedBy\":{i}"))
            .unwrap_or_default()
    ))
}

pub async fn list_cases(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::CASES_LIST, &[])
        .await?;
    let entries = rows
        .iter()
        .map(case_json)
        .collect::<Result<Vec<_>, StatementFailure>>()?;
    Ok(finish(format!("[{}]", entries.join(","))))
}

pub async fn get_case(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::CASE_GET, &[&id])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let case = case_json(row)?;
    let rows = factory
        .run_admin_read_contract(admin, &sql::CASE_SEARCHES, &[&id])
        .await?;
    let searches = rows
        .iter()
        .map(|r| {
            let id: i64 = r.try_get(0).map_err(|_| invalid())?;
            let name: String = r.try_get(1).map_err(|_| invalid())?;
            let status: String = r.try_get(2).map_err(|_| invalid())?;
            let count: Option<i32> = r.try_get(3).map_err(|_| invalid())?;
            let created: String = r.try_get(4).map_err(|_| invalid())?;
            Ok(format!(
                "{{\"id\":{id},\"name\":{},\"status\":{}{count},\"createdAt\":{}}}",
                quote(&name),
                quote(&status),
                quote(&created),
                count = count
                    .map(|n| format!(",\"resultCount\":{n}"))
                    .unwrap_or_default()
            ))
        })
        .collect::<Result<Vec<_>, StatementFailure>>()?;
    Ok(Some(finish(format!(
        "{{\"case\":{case},\"searches\":[{}]}}",
        searches.join(",")
    ))))
}

pub async fn create_case(
    factory: &TxFactory,
    user: &UserPrincipal,
    admin: &AdminPermissionProof,
    name: &str,
    description: &str,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let actor_id = admin.actor().get();
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &json!([name, description]).to_string(),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CASE_CREATE,
            &[&actor_id, &name, &description],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(invalid)
            },
        )
        .await
}

pub async fn update_case(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    id: i64,
    name: Option<&str>,
    description: Option<&str>,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &json!([id, name, description]).to_string(),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CASE_UPDATE,
            &[&id, &name, &description],
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

pub async fn delete_case(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let env = envelope(user.user(), user.generation(), operation, &id.to_string());
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CASE_DELETE,
            &[&id],
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

pub async fn associate_search(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    search: i64,
    case: i64,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &json!([search, case]).to_string(),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::SEARCH_ASSOCIATE,
            &[&search, &case],
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

pub async fn close_case(
    factory: &TxFactory,
    user: &UserPrincipal,
    admin: &AdminPermissionProof,
    id: i64,
    reason: &str,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let actor_id = admin.actor().get();
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &json!([id, reason]).to_string(),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CASE_CLOSE,
            &[&actor_id, &id, &reason, &ip],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(invalid)
            },
        )
        .await
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct HeldMessage {
    pub id: i64,
    pub received_at: String,
}

/// Decode JSON returned by `sql::MESSAGE_HOLD`.
pub fn decode_held_messages(raw: &str) -> Result<Vec<HeldMessage>, StatementFailure> {
    serde_json::from_str::<Vec<HeldMessage>>(raw).map_err(|_| invalid())
}

fn stored_mailbox_ids(query: &str) -> Result<Vec<i64>, StatementFailure> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct StoredQuery {
        mailbox_ids: Option<Vec<i64>>,
    }
    // Derived structs also accept positional arrays, unlike the named JSONB lookups.
    if !query.trim_start().starts_with('{') {
        return Err(invalid());
    }
    let stored: StoredQuery = serde_json::from_str(query).map_err(|_| invalid())?;
    Ok(stored.mailbox_ids.unwrap_or_default())
}

/// Read persisted eDiscovery search metadata and bound results via `AdminReadTx`
/// on `AdminWorkerPool`.
pub async fn get_search(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::SEARCH_GET, &[&id])
        .await?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    let id: i64 = r.try_get(0).map_err(|_| invalid())?;
    let name: String = r.try_get(1).map_err(|_| invalid())?;
    let keywords: String = r
        .try_get::<_, Option<String>>(2)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    let kql: String = r
        .try_get::<_, Option<String>>(3)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    if !kql.is_empty() {
        kql::parse(&kql).map_err(|error| StatementFailure {
            sqlstate: None,
            hint: Some("kql-validation".into()),
            message: format!("invalid KQL query: {error}"),
        })?;
    }

    let from: String = r
        .try_get::<_, Option<String>>(4)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    let date_from: String = r
        .try_get::<_, Option<String>>(5)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    let date_to: String = r
        .try_get::<_, Option<String>>(6)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    let query: String = r.try_get(7).map_err(|_| invalid())?;
    let status: String = r.try_get(8).map_err(|_| invalid())?;
    let count: Option<i32> = r.try_get(9).map_err(|_| invalid())?;
    let case: Option<i64> = r.try_get(10).map_err(|_| invalid())?;
    let created: String = r.try_get(11).map_err(|_| invalid())?;
    let provenance: Option<String> = r.try_get(12).map_err(|_| invalid())?;
    let mut search = format!(
        "{{\"id\":{id},\"name\":{},\"keywords\":{}",
        quote(&name),
        quote(&keywords)
    );
    for (key, value) in [
        ("kql", kql),
        ("fromAddr", from),
        ("dateFrom", date_from),
        ("dateTo", date_to),
    ] {
        if !value.is_empty() {
            search += &format!(",\"{key}\":{}", quote(&value));
        }
    }
    // Read the optional list directly as integers. A malformed stored ID
    // invalidates the search projection before any result rows are emitted.
    let ids = stored_mailbox_ids(&query)?;
    if !ids.is_empty() {
        search += &format!(
            ",\"mailboxIds\":{}",
            serde_json::to_string(&ids).map_err(|_| invalid())?
        );
    }
    if let Some(case) = case {
        search += &format!(",\"caseId\":{case}");
    }
    search += &format!(",\"status\":{}", quote(&status));
    if let Some(count) = count {
        search += &format!(",\"resultCount\":{count}");
    }
    if let Some(prov) = provenance.as_deref().filter(|s| !s.is_empty()) {
        search += &format!(",\"searchProvenance\":{prov}");
    }
    search += &format!(",\"createdAt\":{}}}", quote(&created));
    let mut results = Vec::new();
    if status == "complete" && count.is_some_and(|n| n > 0) && case.is_some() {
        let rows = factory
            .run_admin_read_contract(admin, &sql::SEARCH_RESULTS, &[&id])
            .await?;
        for r in rows {
            let fields = (
                r.try_get::<_, i64>(0),
                r.try_get::<_, String>(1),
                r.try_get::<_, String>(2),
                r.try_get::<_, String>(3),
                r.try_get::<_, String>(4),
            );
            if let (Ok(id), Ok(subject), Ok(from), Ok(received), Ok(mailbox)) = fields {
                results.push(format!(
                    "{{\"from\":{},\"id\":{id},\"mailbox\":{},\"receivedAt\":{},\"subject\":{}}}",
                    quote(&from),
                    quote(&mailbox),
                    quote(&received),
                    quote(&subject)
                ));
            } else {
                return Err(invalid());
            }
        }
    }
    let results = if results.is_empty() {
        "null".into()
    } else {
        format!("[{}]", results.join(","))
    };
    Ok(Some(finish(format!(
        "{{\"results\":{results},\"search\":{search}}}"
    ))))
}

#[cfg(test)]
mod tests {
    use super::stored_mailbox_ids;

    #[test]
    fn stored_search_requires_named_mailbox_ids() {
        for raw in ["[[42]]", "[null]", r#"{"mailboxIds":[42,1.5]}"#] {
            assert!(stored_mailbox_ids(raw).is_err());
        }
        assert_eq!(stored_mailbox_ids("{}").ok(), Some(vec![]));
        assert_eq!(
            stored_mailbox_ids(r#"{"mailboxIds":[9223372036854775807]}"#).ok(),
            Some(vec![i64::MAX])
        );
    }
}
