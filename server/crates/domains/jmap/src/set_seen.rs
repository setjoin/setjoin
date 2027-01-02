//! `SetMessageSeen` (`mail.email.set-seen`, sheet [`MARK_SEEN`]): the Rust
//! command for the `$seen` keyword (RP07, #214; reducer call since #224).
//!
//! [`TxFactory::run_mailbox_set_seen`] binds the verified actor and mailbox.
//! The reducer locks and rechecks authority, compares any state token, and
//! commits the update and its `details.operation` audit row together.
//!
//! [`MARK_SEEN`]: setjoin_contracts::command::MARK_SEEN
use serde_json::value::RawValue;
use setjoin_authz::principals::{MutateCapability, ReadCapability, SetSeenUpdates, TxFactory};
use setjoin_contracts::{
    command::{CommandEnvelope, OperationResult, SetMessageSeen},
    error::ContractError,
    ids::{MailboxId, MessageId, OperationId},
};
use setjoin_db::lifecycle::LifecycleError;
pub use setjoin_pg::{operation_hex, OperationLookup};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use std::collections::BTreeMap;
use std::time::Instant;

use crate::sql;

/// What a committed set-seen did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeenEffect {
    /// `is_read` changed; the state moved from `old_state` to `email_state`.
    Changed { old_state: i64, email_state: i64 },
    /// `is_read` already had the requested value: no state change emitted.
    Unchanged { email_state: i64 },
    /// No such message in the authenticated mailbox.
    NotFound { email_state: i64 },
    /// The reducer reported a per-item error for the message (its
    /// subtransaction rolled back; no state change). `set_error` is the
    /// reducer's `notUpdated` entry as PostgreSQL's JSONB text, verbatim.
    NotUpdated { email_state: i64, set_error: String },
}

/// The command's answer. `result` is `Accepted` only after a confirmed
/// COMMIT; `Unknown` (commit outcome not observed) is never success — look
/// the operation up under current authority with `operation`.
#[derive(Debug)]
pub struct SetSeenReply {
    pub operation: OperationId,
    pub result: OperationResult<SeenEffect>,
    /// Why the command is known not to have committed. Logs only; never sent
    /// to a client.
    pub rejection: Option<Rejection<StatementFailure>>,
}

/// Run `SetMessageSeen` for the authenticated mailbox in one transaction.
///
/// The command's `mailbox` must equal `mutate`'s; a mismatch is rejected
/// before anything is sent.
pub async fn set_message_seen(
    tx_factory: &TxFactory,
    envelope: &CommandEnvelope<SetMessageSeen>,
    mutate: &MutateCapability,
    deadline: Instant,
) -> SetSeenReply {
    let cmd = envelope.command;
    // Validate the command against its envelope. The executor checks the
    // envelope against the sealed actor, scope and generation before BEGIN.
    if let Err(e) = cmd.validate_scope(envelope.authority) {
        return reply(
            envelope.operation,
            CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::Contract(e))),
        );
    }
    let batch = CommandEnvelope {
        operation: envelope.operation,
        authority: envelope.authority,
        binding: envelope.binding,
        payload_digest: envelope.payload_digest,
        command: SetSeenUpdates {
            flags: [(cmd.message, cmd.seen)].into(),
            if_in_state: None,
        },
    };
    let outcome = match tx_factory
        .run_mailbox_set_seen(&mutate.set_seen(), &batch, deadline)
        .await
    {
        CommandOutcome::Committed(raw) => match decode_seen(&raw, cmd.mailbox, cmd.message) {
            Ok(effect) => CommandOutcome::Committed(effect),
            Err(_) => CommandOutcome::Unknown {
                operation: envelope.operation,
            },
        },
        CommandOutcome::RolledBack(reason) => CommandOutcome::RolledBack(reason),
        CommandOutcome::Unknown { operation } => CommandOutcome::Unknown { operation },
    };
    reply(envelope.operation, outcome)
}

/// The legacy empty string is invalid. It stays on the general mutation
/// path for the reducer's per-item error and ownership checks.
#[derive(Clone, Copy, Debug)]
pub struct EmptySeen {
    pub mailbox: MailboxId,
    pub message: MessageId,
}

pub async fn set_message_seen_empty(
    tx_factory: &TxFactory,
    envelope: &CommandEnvelope<EmptySeen>,
    mutate: &MutateCapability,
    deadline: Instant,
) -> SetSeenReply {
    let cmd = envelope.command;
    if mutate.mailbox() != cmd.mailbox {
        return reply(
            envelope.operation,
            CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::Contract(
                ContractError::ScopeMismatch,
            ))),
        );
    }
    let mailbox = mutate.mailbox().get();
    let actor = mutate.actor().get();
    let op_hex = operation_hex(envelope.operation);
    let patches =
        serde_json::json!({cmd.message.decimal(): {"keywords": {"$seen": ""}}}).to_string();
    let outcome = tx_factory
        .run_mailbox_write_contract_pipelined(
            mutate,
            envelope,
            deadline,
            &sql::EMAIL_SET_UPDATE,
            &[&mailbox, &actor, &op_hex, &patches],
            |rows| {
                let [row] = rows.as_slice() else {
                    return Err(failure("expected one update result"));
                };
                let raw = row
                    .try_get::<_, &str>(0)
                    .map_err(|_| failure("invalid update result"))?;
                decode_seen(raw, cmd.mailbox, cmd.message)
            },
        )
        .await;
    reply(envelope.operation, outcome)
}

/// Map the executor's terminal observation onto the operation result.
pub fn reply(
    operation: OperationId,
    outcome: CommandOutcome<SeenEffect, StatementFailure>,
) -> SetSeenReply {
    let (result, rejection) = match outcome {
        CommandOutcome::Committed(effect) => (OperationResult::Accepted(effect), None),
        CommandOutcome::RolledBack(r) => (OperationResult::Rejected, Some(r)),
        CommandOutcome::Unknown { .. } => (OperationResult::Unknown, None),
    };
    SetSeenReply {
        operation,
        result,
        rejection,
    }
}

pub const SET_SEEN: &str = sql::SET_SEEN.sql;
pub const LOOKUP: &str = sql::SET_SEEN_LOOKUP.sql;

/// Look up an operation ID returned by an `Unknown` outcome, under the
/// caller's current authority (`recover(Unknown)` = look up under current
/// authority). Waits on the same transaction-scoped operation lock before
/// reading `mailbox_audit_log` in `READ COMMITTED READ ONLY`.
pub async fn lookup_set_seen(
    tx_factory: &TxFactory,
    read: &ReadCapability,
    operation: OperationId,
) -> Result<OperationLookup, StatementFailure> {
    let mailbox = read.mailbox().get();
    let actor = read.actor().get();
    let op_hex = operation_hex(operation);
    let lock = format!("setjoin-command:{mailbox}:{actor}:{op_hex}");
    let mut tx = tx_factory.begin_mailbox_read(read).await?;
    tx.query_contract(&sql::SET_SEEN_LOOKUP_LOCK, &[&lock])
        .await?;
    let rows = tx
        .query_contract(&sql::SET_SEEN_LOOKUP, &[&mailbox, &actor, &op_hex])
        .await?;
    tx.finish().await?;
    match rows.as_slice() {
        [row] if row.len() == 1 => match row.try_get::<_, bool>(0) {
            Ok(true) => Ok(OperationLookup::Committed),
            Ok(false) => Ok(OperationLookup::Absent),
            Err(_) => Err(failure("operation lookup must return one boolean")),
        },
        _ => Err(failure("operation lookup must return one boolean")),
    }
}

/// Every statement the command body sends, in order.
pub const BODY_STATEMENTS: [&str; 1] = [SET_SEEN];

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SeenResult {
    account_id: String,
    new_state: String,
    not_updated: BTreeMap<String, Box<RawValue>>,
    old_state: String,
    updated: BTreeMap<String, ()>,
}

impl SeenResult {
    pub(crate) fn decode(
        raw: &str,
        mailbox: MailboxId,
        expected_state: Option<&str>,
        ids: impl ExactSizeIterator<Item = MessageId>,
    ) -> Result<Self, StatementFailure> {
        let invalid = || failure("inconsistent Seen result");
        let result: Self = serde_json::from_str(raw).map_err(|_| invalid())?;
        let old = result.old_state.parse::<i64>().map_err(|_| invalid())?;
        let new = result.new_state.parse::<i64>().map_err(|_| invalid())?;
        if result.account_id != mailbox.decimal()
            || result.updated.len() + result.not_updated.len() != ids.len()
            || expected_state.is_some_and(|state| state != result.old_state)
            || (new != old && (result.updated.is_empty() || old.checked_add(1) != Some(new)))
        {
            return Err(invalid());
        }
        for id in ids {
            let id = id.decimal();
            match (
                result.updated.contains_key(&id),
                result.not_updated.get(&id),
            ) {
                (true, None) => {}
                (false, Some(entry)) => {
                    item_error_type(entry)?;
                }
                _ => return Err(invalid()),
            }
        }
        Ok(result)
    }
}

fn item_error_type(entry: &RawValue) -> Result<&str, StatementFailure> {
    #[derive(serde::Deserialize)]
    struct ItemError<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
    }
    serde_json::from_str::<ItemError<'_>>(entry.get())
        .map(|error| error.kind)
        .map_err(|_| failure("missing Seen item error type"))
}

fn decode_seen(
    raw: &str,
    mailbox: MailboxId,
    message: MessageId,
) -> Result<SeenEffect, StatementFailure> {
    let result = SeenResult::decode(raw, mailbox, None, std::iter::once(message))?;
    let invalid = || failure("invalid Seen response");
    let error = match result.not_updated.get(&message.decimal()) {
        Some(entry) => Some((item_error_type(entry)?, entry.get())),
        None => None,
    };
    classify(
        result.old_state.parse().map_err(|_| invalid())?,
        result.new_state.parse().map_err(|_| invalid())?,
        !result.updated.is_empty(),
        error,
    )
}

fn classify(
    old_state: i64,
    email_state: i64,
    updated: bool,
    not_updated: Option<(&str, &str)>,
) -> Result<SeenEffect, StatementFailure> {
    match (updated, not_updated) {
        (true, None) if email_state == old_state => Ok(SeenEffect::Unchanged { email_state }),
        (true, None) => Ok(SeenEffect::Changed {
            old_state,
            email_state,
        }),
        (false, Some(("notFound", _))) if email_state == old_state => {
            Ok(SeenEffect::NotFound { email_state })
        }
        (false, Some((_, raw))) if email_state == old_state => Ok(SeenEffect::NotUpdated {
            email_state,
            set_error: raw.to_owned(),
        }),
        (_, other) => Err(failure(&format!(
            "reducer result inconsistent (notUpdated type {:?})",
            other.map(|(t, _)| t)
        ))),
    }
}

fn failure(message: &str) -> StatementFailure {
    StatementFailure {
        hint: None,
        sqlstate: None,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OP: OperationId = OperationId([0x42; 16]);

    #[test]
    fn unknown_commit_returns_the_operation_for_lookup_never_success() {
        let r = reply(OP, CommandOutcome::Unknown { operation: OP });
        assert_eq!(r.operation, OP);
        assert_eq!(r.result, OperationResult::Unknown);
        assert!(r.rejection.is_none());
    }

    #[test]
    fn only_a_confirmed_commit_is_accepted() {
        let ok = reply(
            OP,
            CommandOutcome::Committed(SeenEffect::Unchanged { email_state: 3 }),
        );
        assert_eq!(
            ok.result,
            OperationResult::Accepted(SeenEffect::Unchanged { email_state: 3 })
        );
        let rolled = reply(OP, CommandOutcome::RolledBack(Rejection::Unavailable));
        assert_eq!(rolled.result, OperationResult::Rejected);
        assert!(matches!(rolled.rejection, Some(Rejection::Unavailable)));
        assert_eq!(rolled.operation, OP);
    }

    #[test]
    fn classifies_the_reducer_result() {
        assert_eq!(
            classify(4, 5, true, None).unwrap(),
            SeenEffect::Changed {
                old_state: 4,
                email_state: 5
            }
        );
        assert_eq!(
            classify(4, 4, true, None).unwrap(),
            SeenEffect::Unchanged { email_state: 4 }
        );
        let nf = r#"{"type": "notFound"}"#;
        assert_eq!(
            classify(4, 4, false, Some(("notFound", nf))).unwrap(),
            SeenEffect::NotFound { email_state: 4 }
        );
        assert!(classify(4, 4, false, None).is_err());
        assert!(classify(4, 5, false, Some(("notFound", nf))).is_err());
    }

    #[test]
    fn a_reducer_item_error_is_a_committed_not_updated_entry() {
        let raw = r#"{"type": "invalidArguments", "description": "Update failed"}"#;
        assert_eq!(
            classify(4, 4, false, Some(("invalidArguments", raw))).unwrap(),
            SeenEffect::NotUpdated {
                email_state: 4,
                set_error: raw.to_owned()
            }
        );
        assert!(classify(4, 5, false, Some(("invalidArguments", raw))).is_err());
    }

    #[test]
    fn seen_result_requires_the_exact_mailbox_state_and_all_requested_items() {
        let mailbox = MailboxId::new(21).unwrap();
        let first = MessageId::new(10).unwrap();
        let second = MessageId::new(12).unwrap();
        let decode = |value: &serde_json::Value| {
            SeenResult::decode(
                &value.to_string(),
                mailbox,
                Some("4"),
                [first, second].into_iter(),
            )
        };
        let expected = serde_json::json!({
            "accountId":"21", "oldState":"4", "newState":"5",
            "updated":{"10":null}, "notUpdated":{"12":{"type":"notFound"}}
        });
        assert_eq!(
            serde_json::to_value(decode(&expected).unwrap()).unwrap(),
            expected
        );
        for (field, value) in [
            ("accountId", serde_json::json!("22")),
            ("oldState", serde_json::json!("04")),
            ("newState", serde_json::json!("6")),
            ("updated", serde_json::json!({"12":null})),
            ("notUpdated", serde_json::json!({"12":{}})),
            ("notUpdated", serde_json::json!({})),
        ] {
            let mut bad = expected.clone();
            bad[field] = value;
            assert!(decode(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_fixed_seen_reducer_runs_in_the_command_body() {
        assert_eq!(BODY_STATEMENTS.len(), 1);
        assert_eq!(
            SET_SEEN,
            "SELECT public.jmap_email_set_seen($1, $2, $3, $4, $5, $6)::text"
        );
    }

    #[test]
    fn no_body_statement_names_a_partitioned_table() {
        for sql in BODY_STATEMENTS {
            let words: Vec<String> = sql
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map(str::to_ascii_lowercase)
                .collect();
            for table in ["messages", "message_tags"] {
                assert!(!words.iter().any(|w| w == table), "{table} in {sql}");
            }
            assert!(setjoin_pg::statement::admit(sql).is_ok(), "{sql}");
        }
    }
}
