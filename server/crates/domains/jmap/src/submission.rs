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
use setjoin_contracts::ids::{ActorId, MailboxId};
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

// The reducer tests the mailbox key for both count and page. Only translate the
// personal primary ID on an owned account. An alias cannot stand for a whole
// mailbox, and a delegate's personal ID does not identify the shared account.
fn translate_identity_ids(filter: &mut Value, owner: Option<ActorId>, mailbox: MailboxId) {
    let Some(ids) = filter.get_mut("identityIds") else {
        return;
    };
    let matches = owner.is_some_and(|user| {
        ids.as_array().is_some_and(|items| {
            items.iter().all(Value::is_string)
                && items
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|id| IdentityId::parse(id) == Ok(IdentityId::Primary(user)))
        })
    });
    *ids = Value::Array(if matches {
        vec![Value::String(mailbox.decimal())]
    } else {
        Vec::new()
    });
}

pub async fn query(
    tx_factory: &TxFactory,
    read: &ReadCapability,
    filter: Option<&str>,
    position: i32,
    limit: i32,
) -> Result<String, StatementFailure> {
    let mailbox = read.mailbox().get();
    let parsed: Option<Value> = filter
        .map(|raw| setjoin_contracts::json::parse_json(raw.as_bytes()))
        .transpose()
        .map_err(|_| invalid_submission())?;
    if let Some(mut filtered) = parsed.filter(|value| value.get("identityIds").is_some()) {
        let actor = read.actor().get();
        let mut tx = tx_factory.begin_mailbox_read_repeatable(read).await?;
        // PUSH_STATE_MAIL requires both mailbox ID and owner ID. Keep the
        // ownership proof and the submission query in the same snapshot.
        let owner = match tx
            .query_contract(&sql::PUSH_STATE_MAIL, &[&mailbox, &actor])
            .await?
            .as_slice()
        {
            [] => None,
            [_] => Some(read.actor()),
            _ => return Err(invalid_submission()),
        };
        translate_identity_ids(&mut filtered, owner, read.mailbox());
        let filter = filtered.to_string();
        let rows = tx
            .query_contract(
                &sql::SUBMISSION_QUERY,
                &[&mailbox, &filter, &position, &limit],
            )
            .await?;
        tx.finish().await?;
        return decode_submission_result(&rows);
    }
    let rows = tx_factory
        .run_mailbox_read_contract(
            read,
            &sql::SUBMISSION_QUERY,
            &[&mailbox, &filter, &position, &limit],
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
    fn primary_identity_uses_the_owned_mailbox_before_paging() {
        let owner = ActorId::new(17).ok();
        let mailbox = MailboxId::new(42).unwrap();
        let mut filter = json!({
            "identityIds": ["i17", "a42", "i17"],
            "emailIds": ["22"], "threadIds": ["t"], "undoStatus": "pending",
        });
        let mut expected = filter.clone();
        expected["identityIds"] = json!(["42"]);
        translate_identity_ids(&mut filter, owner, mailbox);
        assert_eq!(filter, expected);
    }

    #[test]
    fn unrelated_or_malformed_identities_never_select_the_mailbox() {
        let owner = ActorId::new(17).ok();
        let mailbox = MailboxId::new(42).unwrap();
        for ids in [
            json!(["42", "i42", "a42", "d42", "i017"]),
            json!([42, null]),
            json!(["i17", null]),
            json!([]),
            json!("i17"),
            Value::Null,
        ] {
            let mut filter = json!({"identityIds": ids});
            translate_identity_ids(&mut filter, owner, mailbox);
            assert_eq!(filter, json!({"identityIds": []}));
        }
        let mut shared = json!({"identityIds": ["i17"]});
        translate_identity_ids(&mut shared, None, mailbox);
        assert_eq!(shared, json!({"identityIds": []}));
        let mut other = json!({"emailIds": ["22"]});
        translate_identity_ids(&mut other, owner, mailbox);
        assert_eq!(other, json!({"emailIds": ["22"]}));
    }
}
