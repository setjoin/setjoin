//! EmailSubmission and REST undo/recall (#317). Reducers own their effects.
//!
//! Submission mutations (`cancel`, `undo`) require [`SubmitCapability`]
//! (`Owner | send_as | send_on_behalf`, distinct from
//! [`setjoin_authz::principals::MutateCapability`]). `recall` requires
//! [`OwnerCapability`] and runs on `AppPool` via worker-owned `SECURITY DEFINER`
//! `recall_message`. Local-recipient fan-out (`SUBMISSION_SET*`) and cross-mailbox
//! recall source lookup (`SUBMISSION_RECALL_SOURCE`) are cataloged with
//! `SqlScope::WorkerBypass` and decoded here.
use serde_json::Value;
use setjoin_authz::principals::{
    OwnerCapability, ReadCapability, SubmitCapability, TxFactory, UserPrincipal,
};
use setjoin_contracts::command::CommandEnvelope;
use setjoin_contracts::ids::ActorId;
use setjoin_pg::{CommandOutcome, Row, StatementFailure};

use crate::jmap_email_submission_cap_guard::IdentityId;
use crate::sql;

pub async fn get(
    tx_factory: &TxFactory,
    read: &ReadCapability,
    ids: Option<&[i64]>,
) -> Result<String, StatementFailure> {
    let mailbox = read.mailbox().get();
    let ids = ids.map(<[i64]>::to_vec);
    let rows = tx_factory
        .run_mailbox_read_contract(read, &sql::SUBMISSION_GET, &[&mailbox, &ids])
        .await?;
    decode_submission_result(&rows)
}

// Keep the opaque Identity/get values. The reducer matches the immutable
// selector on each action, including aliases that have since been retired.
fn retain_identity_ids(filter: &mut Value, owner: Option<ActorId>) {
    let Some(ids) = filter.get_mut("identityIds") else {
        return;
    };
    match (owner, ids.as_array_mut()) {
        (Some(actor), Some(items)) if items.iter().all(Value::is_string) => {
            items.retain(
                |item| match item.as_str().and_then(|id| IdentityId::parse(id).ok()) {
                    Some(IdentityId::Primary(user)) => user == actor,
                    Some(IdentityId::Alias(_)) => true,
                    None => false,
                },
            );
        }
        _ => *ids = Value::Array(Vec::new()),
    }
}

pub async fn query(
    tx_factory: &TxFactory,
    submit: &SubmitCapability,
    owner: Option<&OwnerCapability>,
    filter: Option<&str>,
    position: i32,
    limit: i32,
) -> Result<String, StatementFailure> {
    let mailbox = submit.mailbox();
    let parsed: Option<Value> = filter
        .map(|raw| setjoin_contracts::json::parse_json(raw.as_bytes()))
        .transpose()
        .map_err(|_| invalid_submission())?;
    let sanitized = parsed
        .filter(|value| value.get("identityIds").is_some())
        .map(|mut value| {
            // Only the owner of this exact account can name personal identities.
            let actor = owner
                .filter(|proof| proof.mailbox() == mailbox && proof.actor() == submit.actor())
                .map(OwnerCapability::actor);
            retain_identity_ids(&mut value, actor);
            value.to_string()
        });
    let filter = sanitized.as_deref().or(filter);
    let rows = tx_factory
        .run_mailbox_read_contract(
            &submit.metadata_read(),
            &sql::SUBMISSION_QUERY,
            &[&mailbox.get(), &filter, &position, &limit],
        )
        .await?;
    decode_submission_result(&rows)
}

#[derive(Clone, Copy, Debug)]
pub struct Submission;

/// Cancel a scheduled submission under the verified sender scope.
pub async fn cancel(
    tx_factory: &TxFactory,
    submit: &SubmitCapability,
    envelope: &CommandEnvelope<Submission>,
    deadline: std::time::Instant,
    email_id: i64,
) -> CommandOutcome<String, StatementFailure> {
    let mailbox = submit.mailbox().get();
    tx_factory
        .run_mailbox_submit_contract_pipelined(
            submit,
            envelope,
            deadline,
            &sql::SUBMISSION_CANCEL,
            &[&mailbox, &email_id],
            |rows| decode_submission_result(&rows),
        )
        .await
}

fn invalid_submission() -> StatementFailure {
    StatementFailure {
        hint: None,
        sqlstate: None,
        message: "invalid submission reducer result".into(),
    }
}

/// Reconcile the exact batch passed to the reducer after S/MIME preprocessing.
/// Each submitted key must have exactly one creation or refusal.
pub(crate) fn validate_creations(
    create: Option<&str>,
    result: &str,
) -> Result<bool, StatementFailure> {
    use serde_json::Map;
    use setjoin_contracts::json::parse_json;

    let submitted: Map<String, Value> =
        parse_json(create.unwrap_or("{}").as_bytes()).map_err(|_| invalid_submission())?;
    let result: Map<String, Value> =
        parse_json(result.as_bytes()).map_err(|_| invalid_submission())?;
    let created = result
        .get("created")
        .and_then(Value::as_object)
        .ok_or_else(invalid_submission)?;
    let rejected = match result.get("notCreated") {
        None => None,
        Some(Value::Object(items)) => Some(items),
        _ => return Err(invalid_submission()),
    };
    let valid = |item: &Value, field: &str| {
        item.get(field)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    if created.len() + rejected.map_or(0, Map::len) != submitted.len()
        || created
            .iter()
            .any(|(key, item)| !submitted.contains_key(key) || !valid(item, "id"))
        || rejected.is_some_and(|items| {
            items.iter().any(|(key, item)| {
                !submitted.contains_key(key) || created.contains_key(key) || !valid(item, "type")
            })
        })
    {
        return Err(invalid_submission());
    }
    Ok(!created.is_empty())
}

/// Decode a single-column JSONB text result from a submission reducer contract.
pub fn decode_submission_result(rows: &[Row]) -> Result<String, StatementFailure> {
    let [row] = rows else {
        return Err(invalid_submission());
    };
    row.try_get(0).map_err(|_| invalid_submission())
}

pub async fn undo(
    tx_factory: &TxFactory,
    submit: &SubmitCapability,
    envelope: &CommandEnvelope<Submission>,
    deadline: std::time::Instant,
    email_id: i64,
) -> CommandOutcome<String, StatementFailure> {
    let mailbox = submit.mailbox().get();
    tx_factory
        .run_mailbox_submit_contract_pipelined(
            submit,
            envelope,
            deadline,
            &sql::SUBMISSION_UNDO,
            &[&mailbox, &email_id],
            |rows| decode_submission_result(&rows),
        )
        .await
}

pub struct RecallSource {
    pub from: String,
    pub received_at: std::time::SystemTime,
    pub mailbox: i64,
    pub message_id: String,
}

/// Decode rows produced by [`crate::sql::SUBMISSION_RECALL_SOURCE`].
pub fn decode_recall_source(rows: &[Row]) -> Result<Option<RecallSource>, StatementFailure> {
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let invalid = || StatementFailure {
        hint: None,
        sqlstate: None,
        message: "invalid recall metadata".into(),
    };
    Ok(Some(RecallSource {
        from: row.try_get(0).map_err(|_| invalid())?,
        received_at: row.try_get(1).map_err(|_| invalid())?,
        mailbox: row.try_get(2).map_err(|_| invalid())?,
        message_id: row.try_get(3).map_err(|_| invalid())?,
    }))
}

pub async fn sender_alias(tx_factory: &TxFactory, user: &UserPrincipal, from: &str) -> bool {
    let uid = user.user().get();
    tx_factory
        .run_user_read_contract(user, &sql::SUBMISSION_SENDER_ALIAS, &[&uid, &from])
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()))
        .unwrap_or(false)
}

/// Auth scope is the mailbox returned by the owner-filtered source lookup.
/// `recall_message` is worker-owned `SECURITY DEFINER` with strict fail-closed
/// GUC binding, so it executes cleanly on `AppPool` via [`TxFactory`].
pub async fn recall(
    tx_factory: &TxFactory,
    owner: &OwnerCapability,
    envelope: &CommandEnvelope<Submission>,
    deadline: std::time::Instant,
    message_id: &str,
) -> CommandOutcome<String, StatementFailure> {
    let actor = owner.actor().get();
    let mailbox = owner.mailbox().get();
    tx_factory
        .run_owner_write_contract_pipelined(
            owner,
            envelope,
            deadline,
            &sql::SUBMISSION_RECALL,
            &[&message_id, &actor, &mailbox],
            |rows| {
                rows.first()
                    .and_then(|row| row.try_get::<_, Option<String>>(0).ok().flatten())
                    .ok_or_else(|| StatementFailure {
                        hint: None,
                        sqlstate: None,
                        message: "recall reducer returned no row".into(),
                    })
            },
        )
        .await
}

/// The raw-MIME attachment pass remains the #328 helper. Resolve its draft
/// predicate with the authenticated mailbox before any submission can write.
pub async fn has_attachments(
    tx_factory: &TxFactory,
    read: &ReadCapability,
    ids: &[i64],
) -> Result<bool, StatementFailure> {
    let mailbox = read.mailbox().get();
    let ids = ids.to_vec();
    let rows = tx_factory
        .run_mailbox_read_contract(read, &sql::SUBMISSION_HAS_ATTACHMENTS, &[&mailbox, &ids])
        .await?;
    Ok(rows
        .first()
        .is_some_and(|row| row.try_get::<_, bool>(0).unwrap_or(false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn alias_only_filter_stays_distinct_from_the_primary_identity() {
        let owner = ActorId::new(17).ok();
        for id in ["a42", "a17", "i17"] {
            let mut filter = json!({"identityIds": [id]});
            retain_identity_ids(&mut filter, owner);
            assert_eq!(filter, json!({"identityIds": [id]}));

            retain_identity_ids(&mut filter, None);
            assert_eq!(filter, json!({"identityIds": []}));
        }
    }

    #[test]
    fn primary_and_alias_selectors_reach_the_reducer_unchanged() {
        let mut filter = json!({
            "identityIds": ["i17", "a42", "i17", "i42", "42", "a7\u{0}", "a9223372036854775807"],
            "emailIds": ["22"], "threadIds": ["t"], "undoStatus": "pending",
        });
        let mut expected = filter.clone();
        expected["identityIds"] = json!(["i17", "a42", "i17", "a9223372036854775807"]);
        retain_identity_ids(&mut filter, ActorId::new(17).ok());
        assert_eq!(filter, expected);
    }

    #[test]
    fn unrelated_or_malformed_identities_never_select_the_mailbox() {
        let owner = ActorId::new(17).ok();
        for ids in [
            json!(["42", "i42", "a042", "d42", "i017", "a9223372036854775808"]),
            json!([42, null]),
            json!(["i17", null]),
            json!([]),
            json!("i17"),
            Value::Null,
        ] {
            let mut filter = json!({"identityIds": ids});
            retain_identity_ids(&mut filter, owner);
            assert_eq!(filter, json!({"identityIds": []}));
        }
        let mut shared = json!({"identityIds": ["i17", "a42"]});
        retain_identity_ids(&mut shared, None);
        assert_eq!(shared, json!({"identityIds": []}));
        let mut other = json!({"emailIds": ["22"]});
        retain_identity_ids(&mut other, owner);
        assert_eq!(other, json!({"emailIds": ["22"]}));
    }
}
