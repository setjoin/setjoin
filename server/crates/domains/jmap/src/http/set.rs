//! General `Email/set` served by Rust (#315, #356 Wave 2a): Go's `emailSet`.
//!
//! [`classify_locked_call`] accepts `Email/set` with Go struct arguments
//! (`accountId`, `ifInState`, `create`, `update`, `destroy`, exact keys,
//! extra keys ignored). Compare opaque state tokens under the mailbox lock.
//! - `create`: JSON object (non-objects skipped like Go `jsonIsObject`);
//!   attachments undergo an R1-scoped `owned_blob_set` ownership gate before
//!   the main transaction.
//! - `update`: standalone `snoozeUntil` patches run via `jmap_email_set_snooze`.
//!   Other patches run via `jmap_email_set_update`. Keys outside the reducer's
//!   bigint range or syntax become per-item `notUpdated` errors after the state
//!   check. A snooze cannot be combined with other changes to the same message.
//! - `destroy`: non-empty string array of any length (`[]` / `null` / absent
//!   skips `jmap_email_set_destroy`; non-empty arrays pass valid `i64`s to the
//!   reducer and fold malformed IDs into `notDestroyed`).
//! - Snooze-only and empty requests use an empty update to read the locked
//!   state and record the usual `email_set` audit row.
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use crate::ports::Worker;
use crate::{sql, EmailSet, SetBatch, TxFactory};
use serde_json::value::RawValue;
use serde_json::Value;
use setjoin_authz::principals::MutateCapability;
use setjoin_contracts::command::CommandEnvelope;
use setjoin_contracts::ids::{Digest, OperationId};
use setjoin_pg::{operation_hex, CommandOutcome, Rejection, Row, StatementFailure};

use super::envelope::{string_array_field, string_field, struct_arguments};
use super::get::parse_id;
use super::reply::{self, marshal_sorted};

// Each snooze is a separate database statement under the mailbox lock.
// Bound those round trips by the session's advertised maxObjectsInSet.
const MAX_SNOOZE_UPDATES: usize = 128;
const INVALID_MESSAGE_ID: &str =
    r#"{"description":"invalid message id","type":"invalidArguments"}"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetArgs {
    Valid {
        raw_account_id: String,
        /// Present when `create` is a JSON object (including `{}`).
        create: Option<String>,
        /// Sorted patches, or `{}` when no other phase can return state.
        ordinary_update: Option<String>,
        /// `(message_id_str, snooze_until_rfc3339)` pairs for `message_snooze`.
        snooze_updates: Vec<(String, String)>,
        /// Present when raw `destroy` array is non-empty (`(valid_ids, bad_ids)`).
        destroy: Option<(Vec<i64>, Vec<String>)>,
    },
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetRequest {
    pub client_id: String,
    pub if_in_state: Option<String>,
    /// Ordinary update keys that cannot be cast by the reducer's bigint sort.
    pub bad_update_ids: Vec<String>,
    pub args: SetArgs,
}

pub(super) struct GatedCreate {
    pub filtered_json: String,
    pub denied: BTreeMap<String, String>,
}

fn json_is_object(raw: &str) -> bool {
    raw.trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{')
}

/// Legacy consumers only understand unconditional, ordinary patches.
pub fn classify_call(raw_args: &str, client_id: &str) -> Option<SetRequest> {
    classify_locked_call(raw_args, client_id).filter(|request| !request.requires_locked_execution())
}

pub(super) fn parse_if_in_state(raw: Option<&RawValue>) -> Result<Option<String>, String> {
    match raw {
        None => Ok(None),
        Some(raw) => {
            string_field(raw.get()).map_err(|_| "ifInState must be a string or null".into())
        }
    }
}

// The reducer orders keys by bigint before entering its per-item exception
// block. Preserve castable keys verbatim, including zero and negative IDs
// (normally notFound), signed/zero-padded decimals and PostgreSQL radix forms.
fn ordinary_id(key: &str) -> Option<i64> {
    let key = key.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    if let Ok(id) = key.parse::<i64>() {
        return Some(id);
    }
    let digits = key.strip_prefix(['+', '-']).unwrap_or(key);
    let (radix, digits) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &digits[2..]),
        [b'0', b'o' | b'O', ..] => (8, &digits[2..]),
        [b'0', b'b' | b'B', ..] => (2, &digits[2..]),
        _ if digits.contains('_') && !digits.starts_with('_') => (10, digits),
        _ => return None,
    };
    if digits.ends_with('_') || digits.contains("__") || digits.contains(['+', '-']) {
        return None;
    }
    let n = i128::from(u64::from_str_radix(&digits.replace('_', ""), radix).ok()?);
    i64::try_from(if key.starts_with('-') { -n } else { n }).ok()
}

pub fn classify_locked_call(raw_args: &str, client_id: &str) -> Option<SetRequest> {
    let fields = struct_arguments(
        raw_args,
        &["accountId", "ifInState", "create", "update", "destroy"],
    )?;
    let invalid = |detail| {
        Some(SetRequest {
            client_id: client_id.to_owned(),
            if_in_state: None,
            bad_update_ids: Vec::new(),
            args: SetArgs::Invalid(detail),
        })
    };
    let raw_account_id = match fields.get("accountId") {
        None => String::new(),
        Some(raw) => match string_field(raw.get()) {
            Ok(opt) => opt.unwrap_or_default(),
            Err(detail) => return invalid(detail),
        },
    };
    let if_in_state = match parse_if_in_state(fields.get("ifInState").map(Box::as_ref)) {
        Ok(state) => state,
        Err(detail) => return invalid(detail),
    };
    let destroy = match fields.get("destroy") {
        None => None,
        Some(raw) => match string_array_field(raw.get()) {
            Ok(None) => None,
            Ok(Some(items)) if items.is_empty() => None,
            Ok(Some(items)) => {
                let (mut ids, mut bad) = (Vec::new(), Vec::new());
                for item in items {
                    match parse_id(&item) {
                        Some(id) => ids.push(id),
                        None => bad.push(item),
                    }
                }
                Some((ids, bad))
            }
            Err(detail) => return invalid(detail),
        },
    };
    let create = match fields.get("create") {
        None => None,
        Some(raw) if raw.get().trim() == "null" || !json_is_object(raw.get()) => None,
        Some(raw) => Some(raw.get().to_owned()),
    };
    let mut snooze_updates = Vec::new();
    let mut bad_update_ids = Vec::new();
    let mut ordinary_update = match fields.get("update") {
        None => None,
        Some(raw) if raw.get().trim() == "null" || !json_is_object(raw.get()) => None,
        Some(raw) => {
            let map: BTreeMap<String, Box<RawValue>> = serde_json::from_str(raw.get()).ok()?;
            let mut ordinary: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
            let mut message_ids = HashSet::new();
            for (id, patch) in map {
                if let Value::Object(fields) = serde_json::from_str(patch.get()).ok()? {
                    if let Some(until) = fields.get("snoozeUntil").filter(|v| !v.is_null()) {
                        if snooze_updates.len() >= MAX_SNOOZE_UPDATES {
                            return invalid("too many snooze updates".into());
                        }
                        if fields.len() != 1 {
                            return invalid(
                                "snoozeUntil cannot be combined with other properties".into(),
                            );
                        }
                        let Some(until) = until
                            .as_str()
                            .filter(|s| setjoin_contracts::rfc3339::is_strict(s))
                        else {
                            return invalid("snoozeUntil must be RFC 3339".into());
                        };
                        snooze_updates.push((id, until.to_owned()));
                        continue;
                    }
                    for name in ["flagDueAt", "flagReminderAt"] {
                        if let Some(date) = fields.get(name).filter(|date| !date.is_null()) {
                            if date
                                .as_str()
                                .and_then(super::family::seam::parse_rfc3339)
                                .is_none()
                            {
                                return invalid(format!("{name} must be RFC 3339"));
                            }
                        }
                    }
                }
                if let Some(message) = ordinary_id(&id) {
                    message_ids.insert(message);
                    ordinary.insert(id, patch);
                } else {
                    bad_update_ids.push(id);
                }
            }
            if snooze_updates
                .iter()
                .filter_map(|(id, _)| parse_id(id))
                .any(|message| !message_ids.insert(message))
            {
                return invalid("snoozeUntil requires a single update per message".into());
            }
            if ordinary.is_empty() && bad_update_ids.is_empty() {
                None
            } else {
                Some(marshal_sorted(&ordinary)?)
            }
        }
    };
    // An empty patch map returns the mailbox's state without bumping it.
    if create.is_none() && ordinary_update.is_none() && destroy.is_none() {
        ordinary_update = Some("{}".into());
    }
    // Match the update reducer's numeric message lock order.
    snooze_updates.sort_by_cached_key(|(id, _)| parse_id(id));
    Some(SetRequest {
        client_id: client_id.to_owned(),
        if_in_state,
        bad_update_ids,
        args: SetArgs::Valid {
            raw_account_id,
            create,
            ordinary_update,
            snooze_updates,
            destroy,
        },
    })
}

/// Extract non-empty `attachments[].blobId` strings from a creation entry,
/// mirroring Go's `attachmentRefs` decode. Returns `None` when malformed so the
/// creation stays in `filtered` for the reducer's own `notCreated` error.
fn extract_creation_blob_ids(raw: &str) -> Option<Vec<String>> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let obj = match val {
        Value::Null => return Some(Vec::new()),
        Value::Object(obj) => obj,
        _ => return None,
    };
    let items = match obj.get("attachments") {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(Value::Array(items)) => items,
        _ => return None,
    };
    let mut out = Vec::new();
    for item in items {
        let item_obj = match item {
            Value::Null => continue,
            Value::Object(obj) => obj,
            _ => return None,
        };
        match item_obj.get("blobId") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                if !s.is_empty() {
                    out.push(s.clone());
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Screen every creation's `attachments[].blobId` via `owned_blob_set` on the
/// BYPASSRLS worker pool before the capability transaction. Fails closed on missing worker
/// or DB error when any attachment blob is referenced.
pub(super) async fn gate_attachment_blob_ownership(
    worker: Option<&Worker>,
    actor: i64,
    source_mailbox: i64,
    raw_create: &str,
) -> Result<GatedCreate, ()> {
    let creates: BTreeMap<String, Box<RawValue>> =
        serde_json::from_str(raw_create).map_err(|_| ())?;
    let mut per_creation: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique: Vec<String> = Vec::new();
    for (id, raw) in &creates {
        let Some(ids) = extract_creation_blob_ids(raw.get()) else {
            // Fail closed: unverifiable attachment references must deny creation.
            per_creation.insert(id.clone(), None);
            continue;
        };
        for blob_id in &ids {
            if seen.insert(blob_id.clone()) {
                unique.push(blob_id.clone());
            }
        }
        per_creation.insert(id.clone(), Some(ids));
    }
    let has_unverifiable = per_creation.values().any(Option::is_none);
    if unique.is_empty() && !has_unverifiable {
        return Ok(GatedCreate {
            filtered_json: marshal_sorted(&creates).ok_or(())?,
            denied: BTreeMap::new(),
        });
    }
    let owned: HashSet<String> = if unique.is_empty() {
        HashSet::new()
    } else {
        let worker = worker.ok_or(())?;
        let rows = super::worker_read_contract(
            worker,
            &crate::sql::EMAIL_SET_OWNED_BLOBS,
            &[&unique, &actor, &source_mailbox],
        )
        .await
        .map_err(|_| ())?;
        crate::email_set::decode_owned_blob_set(&rows)
            .into_iter()
            .collect()
    };
    let mut filtered: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    let mut denied: BTreeMap<String, String> = BTreeMap::new();
    for (id, raw) in creates {
        let blocked = match per_creation.get(&id) {
            Some(Some(ids)) => ids.iter().any(|blob_id| !owned.contains(blob_id)),
            _ => true,
        };
        if blocked {
            denied.insert(
                id,
                r#"{"description":"attachment blob is not owned by the authenticated account","type":"forbidden"}"#
                    .to_owned(),
            );
        } else {
            filtered.insert(id, raw);
        }
    }
    Ok(GatedCreate {
        filtered_json: marshal_sorted(&filtered).ok_or(())?,
        denied,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SetError {
    StateMismatch,
    ServerFail,
}

impl From<StatementFailure> for SetError {
    fn from(_: StatementFailure) -> Self {
        // MailboxTx retains the original statement error for classification.
        Self::ServerFail
    }
}

pub(super) fn check_state(expected: Option<&str>, actual: &str) -> Result<(), SetError> {
    if expected.is_some_and(|state| state != actual) {
        return Err(SetError::StateMismatch);
    }
    Ok(())
}

pub(super) fn result_text(rows: &[Row]) -> Result<String, SetError> {
    let [row] = rows else {
        return Err(SetError::ServerFail);
    };
    row.try_get(0).map_err(|_| SetError::ServerFail)
}

pub(super) fn set_response(
    method: &str,
    outcome: CommandOutcome<String, SetError>,
) -> (String, String) {
    let error = match outcome {
        CommandOutcome::Committed(result) => return (method.into(), result),
        CommandOutcome::RolledBack(Rejection::Body(SetError::StateMismatch)) => {
            reply::jmap_error_json(
                "stateMismatch",
                400,
                "ifInState does not match current state",
            )
        }
        CommandOutcome::RolledBack(Rejection::Statement(failure)) => {
            reply::failure_or_server_fail(crate::classify_failure(&failure))
        }
        CommandOutcome::RolledBack(_) => super::ws_request::server_fail(),
        CommandOutcome::Unknown { .. } => {
            reply::jmap_error_json("serverFail", 500, "commit outcome unknown")
        }
    };
    ("error".into(), error)
}

pub(super) async fn resolve_mutation<C>(
    factory: &TxFactory,
    authorized: &setjoin_authz::Authorized,
    client_ip: &str,
    account: &str,
    operation: [u8; 16],
    digest: Digest,
    command: C,
) -> Result<(MutateCapability, CommandEnvelope<C>), String> {
    let resolved = super::account::resolve_principal(
        factory,
        authorized,
        account,
        super::family::Gate::Mutate,
        client_ip,
    )
    .await
    .map_err(|error| error.json())?;
    let mutate = resolved
        .principal
        .require_mutate()
        .map_err(|_| super::ws_request::server_fail())?;
    let envelope = CommandEnvelope {
        operation: OperationId(operation),
        authority: resolved.auth.authority(),
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: digest,
        command,
    };
    Ok((mutate, envelope))
}

impl SetRequest {
    pub fn requires_locked_execution(&self) -> bool {
        self.if_in_state.is_some()
            || !self.bad_update_ids.is_empty()
            || matches!(
                &self.args,
                SetArgs::Valid { snooze_updates, .. } if !snooze_updates.is_empty()
            )
    }

    pub async fn execute_locked(
        self,
        commands: &super::JmapCommands,
        authorized: &setjoin_authz::Authorized,
        client_ip: &str,
        operation: [u8; 16],
        digest: Digest,
    ) -> (String, String) {
        let (raw_account_id, create, ordinary_update, snooze_updates, destroy) = match self.args {
            SetArgs::Invalid(msg) => {
                return (
                    "error".into(),
                    reply::jmap_error_json("invalidArguments", 400, &msg),
                );
            }
            SetArgs::Valid {
                raw_account_id,
                create,
                ordinary_update,
                snooze_updates,
                destroy,
            } => (
                raw_account_id,
                create,
                ordinary_update,
                snooze_updates,
                destroy,
            ),
        };
        let factory = &commands.tx_factory;
        let (mutate, envelope) = match resolve_mutation(
            factory,
            authorized,
            client_ip,
            &raw_account_id,
            operation,
            digest,
            EmailSet,
        )
        .await
        {
            Ok(resolved) => resolved,
            Err(error) => return ("error".into(), error),
        };
        let mut denied = BTreeMap::new();
        let create = if let Some(raw) = create {
            let worker = commands
                .services
                .as_ref()
                .map(|services| &services.worker)
                .or(commands.worker.as_ref());
            let Ok(gated) = gate_attachment_blob_ownership(
                worker,
                mutate.actor().get(),
                mutate.mailbox().get(),
                &raw,
            )
            .await
            else {
                return ("error".into(), super::ws_request::server_fail());
            };
            denied = gated.denied;
            Some(gated.filtered_json)
        } else {
            None
        };
        let input = LockedBatch {
            if_in_state: self.if_in_state,
            batch: SetBatch {
                create: create.as_deref(),
                update: ordinary_update.as_deref(),
                destroy: destroy.as_ref().map(|(ids, _)| ids.as_slice()),
            },
            snooze_updates,
            bad_update_ids: self.bad_update_ids,
            denied_created: &denied,
            bad_destroy: destroy.as_ref().map_or(&[][..], |(_, bad)| bad.as_slice()),
        };
        run_locked_batch(factory, &envelope, &mutate, input).await
    }
}

struct LockedBatch<'a> {
    if_in_state: Option<String>,
    batch: SetBatch<'a>,
    snooze_updates: Vec<(String, String)>,
    bad_update_ids: Vec<String>,
    denied_created: &'a BTreeMap<String, String>,
    bad_destroy: &'a [String],
}

fn email_snapshot(raw: &str, mailbox: i64) -> Result<String, SetError> {
    let result: Value = serde_json::from_str(raw).map_err(|_| SetError::ServerFail)?;
    let state = result["oldState"].as_str().ok_or(SetError::ServerFail)?;
    if result["accountId"].as_str() != Some(mailbox.to_string().as_str())
        || result["newState"] != state
    {
        return Err(SetError::ServerFail);
    }
    Ok(state.to_owned())
}

/// Use the same phase contracts as email_set_batch. Its pipelined shortcuts
/// cannot run a precondition or a snooze inside their transaction.
async fn run_locked_batch(
    factory: &TxFactory,
    envelope: &CommandEnvelope<EmailSet>,
    mutate: &MutateCapability,
    input: LockedBatch<'_>,
) -> (String, String) {
    let mailbox = mutate.mailbox().get();
    let actor = mutate.actor().get();
    let operation = operation_hex(envelope.operation);
    let deadline = Instant::now() + super::COMMAND_DEADLINE;
    let outcome = factory
        .run_mailbox_locked_tx(mutate, envelope, deadline, async move |tx| {
            tx.prelock_mailbox_hierarchy().await?;
            // Empty updates lock and return the current Email state without
            // touching a message, bumping state, notifying or writing audit.
            let rows = tx
                .query_contract(&sql::EMAIL_SET_UPDATE_PHASE, &[&mailbox, &"{}"])
                .await?;
            let initial = email_snapshot(&result_text(&rows)?, mailbox)?;
            check_state(input.if_in_state.as_deref(), &initial)?;

            let mut updated = Vec::new();
            let mut failed: Vec<_> = input
                .bad_update_ids
                .into_iter()
                .map(|id| (id, INVALID_MESSAGE_ID.to_owned()))
                .collect();
            for (id, until) in input.snooze_updates {
                let Some(message) = parse_id(&id) else {
                    failed.push((id, INVALID_MESSAGE_ID.to_owned()));
                    continue;
                };
                let rows = tx
                    .query_contract(&sql::EMAIL_SET_SNOOZE, &[&mailbox, &message, &until])
                    .await?;
                match snooze_error(&result_text(&rows)?, message)? {
                    None => updated.push(id),
                    Some(error) => failed.push((id, error.into())),
                }
            }

            let mut parts = Vec::new();
            if let Some(create) = input.batch.create {
                let rows = tx
                    .query_contract(&sql::EMAIL_SET_CREATE_PHASE, &[&mailbox, &create])
                    .await?;
                parts.push(result_text(&rows)?);
            }
            if let Some(update) = input.batch.update {
                let rows = tx
                    .query_contract(&sql::EMAIL_SET_UPDATE_PHASE, &[&mailbox, &update])
                    .await?;
                parts.push(result_text(&rows)?);
            }
            if let Some(ids) = input.batch.destroy {
                let rows = tx
                    .query_contract(&sql::EMAIL_SET_DESTROY_PHASE, &[&mailbox, &ids])
                    .await?;
                parts.push(result_text(&rows)?);
            }
            let result = merge_phases(
                &parts,
                input.denied_created,
                input.bad_destroy,
                input.batch.update.is_some(),
                &updated,
                &failed,
                Some((mailbox, &initial)),
            )
            .ok_or(SetError::ServerFail)?;
            let audited = tx
                .execute_contract(&sql::EMAIL_SET_AUDIT, &[&mailbox, &actor, &operation])
                .await?;
            if audited != 1 {
                return Err(SetError::ServerFail);
            }
            Ok(result)
        })
        .await;
    set_response("Email/set", outcome)
}

fn snooze_error(raw: &str, message: i64) -> Result<Option<&'static str>, SetError> {
    let result: Value = serde_json::from_str(raw).map_err(|_| SetError::ServerFail)?;
    if result["messageId"].as_str() != Some(message.to_string().as_str()) {
        return Err(SetError::ServerFail);
    }
    match (result["snoozed"].as_bool(), result.get("type")) {
        (Some(true), None) => Ok(None),
        (Some(false), Some(kind)) if kind == "notFound" => Ok(Some(r#"{"type":"notFound"}"#)),
        (Some(false), Some(kind)) if kind == "invalidArguments" => Ok(Some(
            r#"{"description":"snoozeUntil must be in the future","type":"invalidArguments"}"#,
        )),
        _ => Err(SetError::ServerFail),
    }
}

/// Go's `mergeSetResults` for one phase: the object re-marshalled with sorted
/// keys. `None` when `raw` is not a JSON object.
pub fn merged(raw: &str) -> Option<String> {
    let object: BTreeMap<String, Box<RawValue>> = serde_json::from_str(raw).ok()?;
    marshal_sorted(&object)
}

/// Go's `addSetErrors(result, "notDestroyed", bad)` on the merged result.
pub fn add_not_destroyed(merged_result: &str, bad: &[String]) -> Option<String> {
    if bad.is_empty() {
        return Some(merged_result.to_owned());
    }
    let mut object: BTreeMap<String, Box<RawValue>> = serde_json::from_str(merged_result).ok()?;
    merge_error_map(
        &mut object,
        "notDestroyed",
        bad.iter().map(|id| (id.as_str(), r#"{"type":"notFound"}"#)),
    )?;
    marshal_sorted(&object)
}

fn merge_error_map<'a>(
    object: &mut BTreeMap<String, Box<RawValue>>,
    key: &str,
    entries: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<()> {
    let mut bucket: BTreeMap<String, Box<RawValue>> = match object.get(key) {
        Some(existing) => serde_json::from_str(existing.get()).unwrap_or_default(),
        None => BTreeMap::new(),
    };
    let mut any = false;
    for (id, err_json) in entries {
        any = true;
        bucket.insert(
            id.to_owned(),
            RawValue::from_string(err_json.to_owned()).ok()?,
        );
    }
    if any {
        object.insert(
            key.into(),
            RawValue::from_string(marshal_sorted(&bucket)?).ok()?,
        );
    }
    Some(())
}

/// Merge reducer phase results, attachment ownership `notCreated` errors,
/// malformed `notDestroyed` IDs, and snooze results with RFC 8620 `updated`
/// object shape (`{"<id>": null}`):
/// - Pure ordinary OR ordinary + all-failed snoozes: reducer's `"updated": {"<id>": null}`
/// - Pure snooze with >= 1 success: `"updated": {"<id>": null}`
/// - Mixed ordinary + >= 1 successful snooze: merges both into `"updated": { ... }`.
#[cfg(test)]
fn merge_response(
    parts: &[String],
    denied_created: &BTreeMap<String, String>,
    bad_destroy: &[String],
    had_ordinary_update: bool,
    snooze_updated: &[String],
    snooze_not_updated: &[(String, String)],
) -> Option<String> {
    merge_phases(
        parts,
        denied_created,
        bad_destroy,
        had_ordinary_update,
        snooze_updated,
        snooze_not_updated,
        None,
    )
}

fn merge_phases(
    parts: &[String],
    denied_created: &BTreeMap<String, String>,
    bad_destroy: &[String],
    had_ordinary_update: bool,
    snooze_updated: &[String],
    update_errors: &[(String, String)],
    snapshot: Option<(i64, &str)>,
) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let mut root: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    for part in parts {
        let mut phase: BTreeMap<String, Box<RawValue>> = serde_json::from_str(part).ok()?;
        for key in ["accountId", "oldState", "newState"] {
            serde_json::from_str::<&str>(phase.get(key)?.get()).ok()?;
        }
        // The locked phases form one transition from the first oldState
        // to the last newState. Never splice unrelated results together.
        if !root.is_empty() {
            let account = phase.remove("accountId")?;
            let old_state = phase.remove("oldState")?;
            if account.get() != root.get("accountId")?.get()
                || old_state.get() != root.get("newState")?.get()
            {
                return None;
            }
        }
        root.extend(phase);
    }
    if let Some((mailbox, initial)) = snapshot {
        let account: &str = serde_json::from_str(root.get("accountId")?.get()).ok()?;
        let old: &str = serde_json::from_str(root.get("oldState")?.get()).ok()?;
        if account != mailbox.to_string() || (snooze_updated.is_empty() && old != initial) {
            return None;
        }
        // The first ordinary phase starts *after* all successful snoozes.
        root.insert(
            "oldState".into(),
            serde_json::value::to_raw_value(initial).ok()?,
        );
    } else if !snooze_updated.is_empty() {
        return None;
    }
    if !denied_created.is_empty() {
        merge_error_map(
            &mut root,
            "notCreated",
            denied_created.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )?;
    }
    if !bad_destroy.is_empty() {
        merge_error_map(
            &mut root,
            "notDestroyed",
            bad_destroy
                .iter()
                .map(|id| (id.as_str(), r#"{"type":"notFound"}"#)),
        )?;
    }
    if !snooze_updated.is_empty() {
        let mut updated_map: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
        if had_ordinary_update {
            if let Some(existing) = root.get("updated") {
                match serde_json::from_str::<Value>(existing.get()) {
                    Ok(Value::Object(entries)) => {
                        for (k, v) in entries {
                            let raw = serde_json::to_string(&v).ok()?;
                            updated_map.insert(k, RawValue::from_string(raw).ok()?);
                        }
                    }
                    Ok(Value::Array(items)) => {
                        for item in items {
                            let key = match item {
                                Value::Number(n) => n.to_string(),
                                Value::String(s) => s,
                                _ => continue,
                            };
                            updated_map.insert(key, RawValue::from_string("null".to_owned()).ok()?);
                        }
                    }
                    _ => {}
                }
            }
        }
        for id in snooze_updated {
            updated_map.insert(id.clone(), RawValue::from_string("null".to_owned()).ok()?);
        }
        root.insert(
            "updated".into(),
            RawValue::from_string(marshal_sorted(&updated_map)?).ok()?,
        );
    }
    if !update_errors.is_empty() {
        merge_error_map(
            &mut root,
            "notUpdated",
            update_errors.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )?;
    }
    marshal_sorted(&root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snooze_replies_must_identify_the_item_and_a_known_result() {
        assert_eq!(
            snooze_error(r#"{"messageId":"5","snoozed":true}"#, 5),
            Ok(None)
        );
        for kind in ["notFound", "invalidArguments"] {
            let raw = serde_json::json!({"messageId":"5","snoozed":false,"type":kind});
            let item = snooze_error(&raw.to_string(), 5).unwrap().unwrap();
            assert_eq!(serde_json::from_str::<Value>(item).unwrap()["type"], kind);
        }
        for raw in [
            r#"{"messageId":"6","snoozed":true}"#,
            r#"{"messageId":5,"snoozed":true}"#,
            r#"{"messageId":"05","snoozed":true}"#,
            r#"{"snoozed":true}"#,
            r#"{"messageId":"5","snoozed":true,"type":"notFound"}"#,
            r#"{"messageId":"5","snoozed":false,"type":"snooze_tag_missing"}"#,
            r#"{"messageId":"5","snoozed":false}"#,
            r#"{"messageId":"5","type":"notFound"}"#,
            "null",
        ] {
            assert_eq!(snooze_error(raw, 5), Err(SetError::ServerFail));
        }
    }

    #[test]
    fn conditional_writes_preserve_the_token_and_bypass_the_unconditional_adapter() {
        for raw in [
            r#"{"accountId":"12","ifInState":"0","create":{"c":{}}}"#,
            r#"{"accountId":"12","ifInState":"0","update":{"5":{"keywords":{"$seen":true}}}}"#,
            r#"{"accountId":"12","ifInState":"0","update":{"5":{"snoozeUntil":"2030-02-03T10:30:00Z"}}}"#,
            r#"{"accountId":"12","ifInState":"0","destroy":["5"]}"#,
        ] {
            assert!(crate::http::seen::classify_call("Email/set", raw, "c1").is_none());
            let request = classify_locked_call(raw, "c1").unwrap();
            assert!(request.requires_locked_execution());
            assert!(matches!(request.args, SetArgs::Valid { .. }));
            assert_eq!(request.if_in_state.as_deref(), Some("0"));
            assert_eq!(check_state(request.if_in_state.as_deref(), "0"), Ok(()));
        }
        let bad = classify_call(r#"{"accountId":"12","ifInState":1}"#, "c1").unwrap();
        assert_eq!(
            bad.args,
            SetArgs::Invalid("ifInState must be a string or null".into())
        );
    }

    #[test]
    fn opaque_preconditions_only_match_exactly_and_report_method_errors() {
        let initial =
            email_snapshot(r#"{"accountId":"12","oldState":"0","newState":"0"}"#, 12).unwrap();
        assert_eq!(check_state(None, &initial), Ok(()));
        for stale in ["", "00", " 0", "1"] {
            assert_eq!(
                check_state(Some(stale), &initial),
                Err(SetError::StateMismatch)
            );
        }
        for method in ["Email/set", "Mailbox/set"] {
            let (name, raw) = set_response(
                method,
                CommandOutcome::RolledBack(Rejection::Body(SetError::StateMismatch)),
            );
            assert_eq!(name, "error");
            let error: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(error["type"], "urn:ietf:params:jmap:error:stateMismatch");
        }
        for raw in [
            r#"{"accountId":"13","oldState":"0","newState":"0"}"#,
            r#"{"accountId":12,"oldState":"0","newState":"0"}"#,
            r#"{"accountId":"012","oldState":"0","newState":"0"}"#,
            r#"{"oldState":"0","newState":"0"}"#,
            r#"{"accountId":"12","oldState":0,"newState":0}"#,
            r#"{"accountId":"12","oldState":"0","newState":"00"}"#,
            r#"{"accountId":"12","oldState":"0"}"#,
            r#"{"accountId":"12","oldState":null,"newState":"0"}"#,
            r#"{"accountId":"12","oldState":"0","newState":"1"}"#,
        ] {
            assert_eq!(email_snapshot(raw, 12), Err(SetError::ServerFail));
        }
    }

    #[test]
    fn widened_set_handles_empty_update_empty_destroy_null_if_in_state_and_over_256() {
        let r = classify_call(
            r#"{"accountId":"0012","ifInState":null,"create":null,"update":{"+20":{"keywords":{"$seen":true}},"003":{"mailboxIds":{"9":true}}},"destroy":[],"extra":1}"#,
            "c1",
        )
        .unwrap();
        assert_eq!(r.if_in_state, None);
        assert_eq!(
            r.args,
            SetArgs::Valid {
                raw_account_id: "0012".into(),
                create: None,
                ordinary_update: Some(
                    r#"{"+20":{"keywords":{"$seen":true}},"003":{"mailboxIds":{"9":true}}}"#.into()
                ),
                snooze_updates: Vec::new(),
                destroy: None,
            }
        );

        let r = classify_call(r#"{"accountId":"12","update":{},"destroy":[]}"#, "c1").unwrap();
        assert_eq!(
            r.args,
            SetArgs::Valid {
                raw_account_id: "12".into(),
                create: None,
                ordinary_update: Some("{}".into()),
                snooze_updates: Vec::new(),
                destroy: None,
            }
        );

        let many = (1..=300)
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        let r =
            classify_call(&format!(r#"{{"accountId":"12","destroy":[{many}]}}"#), "c1").unwrap();
        assert!(matches!(
            r.args,
            SetArgs::Valid {
                destroy: Some((ref ids, _)),
                ..
            } if ids.len() == 300
        ));
    }

    #[test]
    fn ordinary_update_rejects_only_keys_outside_bigint_syntax_or_range() {
        for id in [
            "+20",
            "003",
            "0",
            "-0",
            "-1",
            "\t-9223372036854775808 ",
            "9_223_372_036_854_775_807",
            "0x_Ff",
            "-0X8000000000000000",
            "0o17",
            "0b10_01",
        ] {
            assert!(ordinary_id(id).is_some(), "{id}");
        }
        assert_eq!(ordinary_id("-0X8000000000000000"), Some(i64::MIN));
        for id in [
            "",
            "local",
            "9223372036854775808",
            "-9223372036854775809",
            "0x8000000000000000",
            "-0x8000000000000001",
            "0b02",
            "0o8",
            "0x+1",
            "_5",
            "5__0",
            "5_",
        ] {
            assert!(ordinary_id(id).is_none(), "{id}");
        }
    }

    #[test]
    fn ordinary_key_errors_keep_raw_ids_and_require_the_locked_adapter() {
        let raw = r#"{"accountId":"12","update":{
            "local-id":{},"003":{},"+20":{},"-1":{},"0":{},"9223372036854775808":{}
        }}"#;
        assert!(classify_call(raw, "mixed").is_none());
        let request = classify_locked_call(raw, "mixed").unwrap();
        assert!(request.requires_locked_execution());
        assert_eq!(request.bad_update_ids, ["9223372036854775808", "local-id"]);
        let SetArgs::Valid {
            ordinary_update: Some(update),
            ..
        } = request.args
        else {
            panic!("expected an ordinary update");
        };
        assert_eq!(update, r#"{"+20":{},"-1":{},"0":{},"003":{}}"#);

        let part = r#"{"accountId":"12","oldState":"3","newState":"4","updated":{"20":null},"notUpdated":{"90":{"type":"notFound"}}}"#;
        let errors = request
            .bad_update_ids
            .into_iter()
            .map(|id| (id, INVALID_MESSAGE_ID.to_owned()))
            .collect::<Vec<_>>();
        let result = merge_response(&[part.into()], &BTreeMap::new(), &[], true, &[], &errors);
        assert_eq!(
            result.unwrap(),
            concat!(
                r#"{"accountId":"12","newState":"4","notUpdated":{"90":{"type":"notFound"},"#,
                r#""9223372036854775808":{"description":"invalid message id","type":"invalidArguments"},"#,
                r#""local-id":{"description":"invalid message id","type":"invalidArguments"}},"#,
                r#""oldState":"3","updated":{"20":null}}"#
            )
        );
    }

    #[test]
    fn invalid_update_ids_do_not_hide_method_level_date_errors() {
        for field in ["flagDueAt", "flagReminderAt", "snoozeUntil"] {
            let raw = serde_json::json!({
                "accountId":"12",
                "update":{"local-id":{(field):"2030-03-04T01:00:00"}}
            });
            let request = classify_locked_call(&raw.to_string(), "bad-date").unwrap();
            assert_eq!(
                request.args,
                SetArgs::Invalid(format!("{field} must be RFC 3339"))
            );
        }
    }

    #[test]
    fn followup_rejects_an_offsetless_reminder() {
        let request = classify_call(
            r#"{"accountId":"12","update":{"17":{"flagReminderAt":"2030-02-03T10:30:00"}}}"#,
            "c1",
        )
        .expect("Email/set request");
        assert_eq!(
            request.args,
            SetArgs::Invalid("flagReminderAt must be RFC 3339".into())
        );
    }

    #[test]
    fn snooze_statement_count_is_bounded_before_taking_locks() {
        let mut updates = serde_json::json!({});
        for id in 1..=MAX_SNOOZE_UPDATES + 1 {
            updates[id.to_string()] = serde_json::json!({"snoozeUntil":"2030-02-03T10:30:00Z"});
        }
        let raw = serde_json::json!({"accountId":"12","update":updates});
        let request = classify_locked_call(&raw.to_string(), "limit").unwrap();
        assert_eq!(
            request.args,
            SetArgs::Invalid("too many snooze updates".into())
        );
    }

    #[test]
    fn snooze_rejects_sibling_properties_before_dispatch() {
        for mut patch in [
            serde_json::json!({"keywords": {"$seen": true}}),
            serde_json::json!({"mailboxIds": {"9": true}}),
            serde_json::json!({"keywords/$flagged": null}),
            serde_json::json!({"flagDueAt": "2030-02-04T10:30:00Z"}),
        ] {
            patch["snoozeUntil"] = "2030-02-03T10:30:00Z".into();
            let raw = serde_json::json!({"accountId": "12", "update": {"5": patch}});
            assert_eq!(
                classify_call(&raw.to_string(), "c1").unwrap().args,
                SetArgs::Invalid("snoozeUntil cannot be combined with other properties".into())
            );
        }
    }

    #[test]
    fn snooze_rejects_updates_to_the_same_numeric_message() {
        let snooze = serde_json::json!({"snoozeUntil":"2030-02-03T10:30:00Z"});
        let seen = serde_json::json!({"keywords/$seen":true});
        for (id, other, patch) in [
            ("5", "05", &seen),
            ("+5", "5", &seen),
            ("5", " 0x_5 ", &seen),
            ("5", "+5", &snooze),
        ] {
            let raw = serde_json::json!({"accountId":"12","update":{(id):snooze,(other):patch}});
            assert_eq!(
                classify_locked_call(&raw.to_string(), "c1").unwrap().args,
                SetArgs::Invalid("snoozeUntil requires a single update per message".into()),
                "{id} and {other}"
            );
        }

        let raw = serde_json::json!({
            "accountId":"12","update":{"05":snooze,"0x6":seen,"bad":snooze,"other":snooze}
        });
        let request = classify_locked_call(&raw.to_string(), "c1").unwrap();
        assert!(matches!(
            request.args,
            SetArgs::Valid { ordinary_update: Some(update), snooze_updates, .. }
                if update == r#"{"0x6":{"keywords/$seen":true}}"#
                    && snooze_updates.iter().map(|(id, _)| id.as_str()).eq(["bad", "other", "05"])
        ));
    }

    #[test]
    fn malformed_snooze_cannot_fall_through_to_ordinary_update() {
        let request = classify_call(
            r#"{"accountId":"12","update":{"5":{"snoozeUntil":"2030-02-03T10:30:00"}}}"#,
            "c1",
        )
        .unwrap();
        assert_eq!(
            request.args,
            SetArgs::Invalid("snoozeUntil must be RFC 3339".into())
        );
    }

    #[test]
    fn wave2a_claims_create_snooze_mixed_and_zero_phase() {
        let r = classify_locked_call(
            r#"{"accountId":"12","create":{"a":{}},"update":{"1":{"snoozeUntil":"2026-12-01T08:00:00.000Z"},"2":{"snoozeUntil":null},"3":{"keywords":{"$seen":true}}},"destroy":["4","bad"]}"#,
            "c1",
        )
        .unwrap();
        assert_eq!(
            r.args,
            SetArgs::Valid {
                raw_account_id: "12".into(),
                create: Some(r#"{"a":{}}"#.into()),
                ordinary_update: Some(
                    r#"{"2":{"snoozeUntil":null},"3":{"keywords":{"$seen":true}}}"#.into()
                ),
                snooze_updates: vec![("1".into(), "2026-12-01T08:00:00.000Z".into())],
                destroy: Some((vec![4], vec!["bad".into()])),
            }
        );

        let zero = classify_call(r#"{"accountId":"12"}"#, "c1").unwrap();
        assert_eq!(
            zero.args,
            SetArgs::Valid {
                raw_account_id: "12".into(),
                create: None,
                ordinary_update: Some("{}".into()),
                snooze_updates: Vec::new(),
                destroy: None,
            }
        );

        // Non-object create/update are skipped just like Go jsonIsObject.
        let non_obj =
            classify_call(r#"{"accountId":"12","create":[1],"update":123}"#, "c1").unwrap();
        assert_eq!(
            non_obj.args,
            SetArgs::Valid {
                raw_account_id: "12".into(),
                create: None,
                ordinary_update: Some("{}".into()),
                snooze_updates: Vec::new(),
                destroy: None,
            }
        );
    }

    #[test]
    fn merge_preserves_first_and_last_states_across_all_phases() {
        let parts = [
            r#"{"accountId":"12","oldState":"1","newState":"2","created":{"c":{"id":"5"}}}"#.into(),
            r#"{"accountId":"12","oldState":"2","newState":"3","updated":{"6":null}}"#.into(),
            r#"{"accountId":"12","oldState":"3","newState":"4","destroyed":["7"]}"#.into(),
        ];
        let result = merge_response(&parts, &BTreeMap::new(), &[], true, &[], &[]).unwrap();
        assert_eq!(
            result,
            r#"{"accountId":"12","created":{"c":{"id":"5"}},"destroyed":["7"],"newState":"4","oldState":"1","updated":{"6":null}}"#
        );
    }

    #[test]
    fn merge_rejects_missing_or_inconsistent_state() {
        let denied = BTreeMap::new();
        let merge = |parts: &[String]| merge_response(parts, &denied, &[], false, &[], &[]);
        assert!(merge(&[]).is_none());
        for bad in [
            r#"{"accountId":"12","oldState":"2"}"#,
            r#"{"accountId":"12","oldState":"2","newState":null}"#,
            r#"{"accountId":"13","oldState":"2","newState":"3"}"#,
            r#"{"accountId":"12","oldState":"9","newState":"10"}"#,
        ] {
            let first = r#"{"accountId":"12","oldState":"1","newState":"2"}"#;
            assert!(merge(&[first.into(), bad.into()]).is_none());
        }
    }

    #[test]
    fn snoozes_need_a_locked_snapshot_and_use_numeric_message_order() {
        let request = classify_locked_call(
            r#"{"accountId":"12","update":{"10":{"snoozeUntil":"2030-02-03T10:30:00Z"},"2":{"snoozeUntil":"2030-02-03T10:30:00Z"}}}"#,
            "s",
        )
        .unwrap();
        assert!(request.requires_locked_execution());
        assert!(matches!(
            request.args,
            SetArgs::Valid { snooze_updates, .. }
                if snooze_updates.iter().map(|(id, _)| id.as_str()).eq(["2", "10"])
        ));
        let parts = [r#"{"accountId":"12","oldState":"2","newState":"2"}"#.into()];
        let denied = BTreeMap::new();
        let updated = ["2".into(), "10".into()];
        let merge = |snapshot| merge_phases(&parts, &denied, &[], true, &updated, &[], snapshot);
        assert!(merge(None).is_none());
        assert!(merge(Some((13, "0"))).is_none());
        assert_eq!(
            merge(Some((12, "0"))).unwrap(),
            r#"{"accountId":"12","newState":"2","oldState":"0","updated":{"10":null,"2":null}}"#
        );
    }

    #[test]
    fn q1_updated_shape_matrix() {
        let ord =
            r#"{"accountId":"12","newState":"2","notUpdated":{},"oldState":"1","updated":{"10":null}}"#
                .to_owned();
        // 1. Pure ordinary -> RFC 8620 ID-keyed object
        assert_eq!(
            merge_response(
                std::slice::from_ref(&ord),
                &BTreeMap::new(),
                &[],
                true,
                &[],
                &[]
            )
            .unwrap(),
            r#"{"accountId":"12","newState":"2","notUpdated":{},"oldState":"1","updated":{"10":null}}"#
        );
        // 2. Ordinary + all-failed snooze -> object kept
        assert_eq!(
            merge_response(
                std::slice::from_ref(&ord),
                &BTreeMap::new(),
                &[],
                true,
                &[],
                &[(
                    "bad".into(),
                    r#"{"description":"invalid message id","type":"invalidArguments"}"#.into()
                )],
            )
            .unwrap(),
            r#"{"accountId":"12","newState":"2","notUpdated":{"bad":{"description":"invalid message id","type":"invalidArguments"}},"oldState":"1","updated":{"10":null}}"#
        );
        // 3. Pure snooze -> empty update supplies the post-snooze state.
        let snooze = classify_locked_call(
            r#"{"accountId":"12","update":{"5":{"snoozeUntil":"2030-02-03T10:30:00Z"}}}"#,
            "c1",
        )
        .unwrap();
        assert!(matches!(
            snooze.args,
            SetArgs::Valid {
                ordinary_update: Some(update),
                snooze_updates,
                ..
            } if update == "{}" && snooze_updates.len() == 1
        ));
        let snapshot =
            r#"{"accountId":"12","oldState":"2","newState":"2","updated":{},"notUpdated":{}}"#;
        assert_eq!(
            merge_phases(
                &[snapshot.into()],
                &BTreeMap::new(),
                &[],
                true,
                &["5".into()],
                &[],
                Some((12, "1")),
            )
            .unwrap(),
            r#"{"accountId":"12","newState":"2","notUpdated":{},"oldState":"1","updated":{"5":null}}"#
        );
        // 4. Mixed ordinary + >=1 successful snooze -> object map preserving both
        assert_eq!(
            merge_phases(
                &[ord],
                &BTreeMap::new(),
                &[],
                true,
                &["5".into()],
                &[],
                Some((12, "0")),
            )
            .unwrap(),
            r#"{"accountId":"12","newState":"2","notUpdated":{},"oldState":"0","updated":{"10":null,"5":null}}"#
        );
    }

    #[test]
    fn merges_and_reports_bad_ids() {
        let raw = r#"{"newState": "2", "updated": [], "oldState": "1", "accountId": "12", "destroyed": [5], "notDestroyed": {"7": {"type": "notFound"}}}"#;
        let m = merged(raw).unwrap();
        assert_eq!(
            m,
            r#"{"accountId":"12","destroyed":[5],"newState":"2","notDestroyed":{"7":{"type":"notFound"}},"oldState":"1","updated":[]}"#
        );
        assert_eq!(
            add_not_destroyed(&m, &["a>".into(), "7".into()]).unwrap(),
            r#"{"accountId":"12","destroyed":[5],"newState":"2","notDestroyed":{"7":{"type":"notFound"},"a>":{"type":"notFound"}},"oldState":"1","updated":[]}"#
        );
    }
}
