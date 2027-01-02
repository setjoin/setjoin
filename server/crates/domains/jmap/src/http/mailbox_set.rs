//! Shared Mailbox/set and Identity/set decoding. Mailbox state is checked
//! under the same mailbox lock as the atomic batch reducer.
use std::time::Instant;

use serde_json::Value;
use setjoin_contracts::ids::Digest;

use super::envelope::{
    single_call_with_capability, string_array_field, string_field, struct_arguments,
};
use super::set::{self, SetError};
use crate::sql;

pub enum MailboxSetArgs {
    Valid {
        create: Option<String>,
        update: Option<String>,
        destroy: Option<Vec<i64>>,
        bad: Vec<String>,
    },
    Invalid(String),
}

pub struct Request {
    pub method: &'static str,
    pub raw_account_id: String,
    pub client_id: String,
    pub if_in_state: Option<String>,
    pub args: MailboxSetArgs,
}

pub fn classify(body: &[u8]) -> Option<Request> {
    let call = single_call_with_capability(body, "Mailbox/set", "urn:ietf:params:jmap:mail")?;
    classify_locked_call("Mailbox/set", &call.raw_args, &call.client_id)
}

pub fn classify_identity(body: &[u8]) -> Option<Request> {
    let call =
        single_call_with_capability(body, "Identity/set", "urn:ietf:params:jmap:submission")?;
    classify_call("Identity/set", &call.raw_args, &call.client_id)
}

pub fn classify_call(method: &str, raw_args: &str, client_id: &str) -> Option<Request> {
    // The old pipelined dispatcher cannot enforce a precondition.
    classify_locked_call(method, raw_args, client_id).filter(|r| r.if_in_state.is_none())
}

pub fn classify_locked_call(method: &str, raw_args: &str, client_id: &str) -> Option<Request> {
    let method: &'static str = match method {
        "Mailbox/set" => "Mailbox/set",
        "Identity/set" => "Identity/set",
        _ => return None,
    };
    let fields = struct_arguments(
        raw_args,
        &["accountId", "ifInState", "create", "update", "destroy"],
    )?;
    let invalid = |raw_account_id: String, msg: String| {
        Some(Request {
            method,
            raw_account_id,
            client_id: client_id.to_owned(),
            if_in_state: None,
            args: MailboxSetArgs::Invalid(msg),
        })
    };
    let raw_account_id = match fields.get("accountId") {
        None => String::new(),
        Some(raw) => match string_field(raw.get()) {
            Ok(opt) => opt.unwrap_or_default(),
            Err(msg) => return invalid(String::new(), msg),
        },
    };
    let if_in_state = match set::parse_if_in_state(fields.get("ifInState").map(Box::as_ref)) {
        Ok(state) => state,
        Err(msg) => return invalid(raw_account_id, msg),
    };
    // Identity state comes from users.updated_at. The mailbox counter cannot
    // authorize an alias edit, and the owner-only writer has no locked read.
    if method == "Identity/set" && if_in_state.is_some() {
        return invalid(
            raw_account_id,
            "Identity/set does not support ifInState".into(),
        );
    }
    let object_field = |key: &str| -> Result<Option<String>, String> {
        let Some(raw) = fields.get(key) else {
            return Ok(None);
        };
        let trimmed = raw.get().trim();
        if trimmed == "null" {
            return Ok(None);
        }
        if trimmed.starts_with('{') {
            return Ok(Some(raw.get().to_owned()));
        }
        Err(format!("invalid {key} argument"))
    };
    let create = match object_field("create") {
        Ok(v) => v,
        Err(msg) => return invalid(raw_account_id, msg),
    };
    let update = match object_field("update") {
        Ok(v) => v,
        Err(msg) => return invalid(raw_account_id, msg),
    };
    let mut bad = Vec::new();
    let destroy = match fields.get("destroy") {
        None => None,
        Some(raw) => match string_array_field(raw.get()) {
            Ok(None) => None,
            Ok(Some(items)) if items.is_empty() => None,
            Ok(Some(items)) => {
                let mut ids = Vec::new();
                for id in items {
                    match super::get::parse_id(&id) {
                        Some(id) => ids.push(id),
                        None => bad.push(id),
                    }
                }
                Some(ids)
            }
            Err(msg) => return invalid(raw_account_id, msg),
        },
    };
    Some(Request {
        method,
        raw_account_id,
        client_id: client_id.to_owned(),
        if_in_state,
        args: MailboxSetArgs::Valid {
            create,
            update,
            destroy,
            bad,
        },
    })
}

fn mailbox_snapshot(raw: &str, mailbox: i64) -> Result<String, SetError> {
    let result: Value = serde_json::from_str(raw).map_err(|_| SetError::ServerFail)?;
    if result["accountId"].as_str() != Some(mailbox.to_string().as_str()) {
        return Err(SetError::ServerFail);
    }
    result["state"]
        .as_str()
        .map(str::to_owned)
        .ok_or(SetError::ServerFail)
}

impl Request {
    /// Only Mailbox/set uses this path. Identity/set retains its owner gate.
    pub async fn execute_locked(
        self,
        commands: &super::JmapCommands,
        authorized: &setjoin_authz::Authorized,
        client_ip: &str,
        operation: [u8; 16],
        digest: Digest,
    ) -> (String, String) {
        if self.method != "Mailbox/set" {
            return ("error".into(), super::ws_request::server_fail());
        }
        let (create, update, destroy, bad) = match self.args {
            MailboxSetArgs::Valid {
                create,
                update,
                destroy,
                bad,
            } => (create, update, destroy, bad),
            MailboxSetArgs::Invalid(msg) => {
                return (
                    "error".into(),
                    super::reply::jmap_error_json("invalidArguments", 400, &msg),
                );
            }
        };
        let factory = &commands.tx_factory;
        let (mutate, envelope) = match set::resolve_mutation(
            factory,
            authorized,
            client_ip,
            &self.raw_account_id,
            operation,
            digest,
            (),
        )
        .await
        {
            Ok(resolved) => resolved,
            Err(error) => return ("error".into(), error),
        };
        let mailbox = mutate.mailbox().get();
        let deadline = Instant::now() + super::COMMAND_DEADLINE;
        let outcome = factory
            .run_mailbox_locked_tx(&mutate, &envelope, deadline, async move |tx| {
                tx.prelock_mailbox_hierarchy().await?;
                // Empty ids select no tags and work for delegated mailboxes.
                let rows = tx
                    .query_contract(
                        &sql::MAILBOX_GET,
                        &[&mailbox, &Vec::<i64>::new(), &Vec::<String>::new()],
                    )
                    .await?;
                let initial = mailbox_snapshot(&set::result_text(&rows)?, mailbox)?;
                set::check_state(self.if_in_state.as_deref(), &initial)?;
                let rows = tx
                    .query_contract(&sql::MAILBOX_SET, &[&mailbox, &create, &update, &destroy])
                    .await?;
                mailbox_response(
                    &set::result_text(&rows)?,
                    mailbox,
                    initial,
                    create.is_none() && update.is_none() && destroy.is_none(),
                    &bad,
                )
            })
            .await;
        set::set_response("Mailbox/set", outcome)
    }
}

fn mailbox_response(
    raw: &str,
    mailbox: i64,
    initial: String,
    empty: bool,
    bad: &[String],
) -> Result<String, SetError> {
    let mut result: Value = serde_json::from_str(raw).map_err(|_| SetError::ServerFail)?;
    if empty {
        if !result.as_object().is_some_and(|fields| fields.is_empty()) {
            return Err(SetError::ServerFail);
        }
        result = serde_json::json!({"accountId": mailbox.to_string(), "newState": initial});
    }
    if result["accountId"].as_str() != Some(mailbox.to_string().as_str())
        || !result["newState"].is_string()
    {
        return Err(SetError::ServerFail);
    }
    // The batch reducer overlays each phase, including its oldState.
    result["oldState"] = initial.into();
    let merged = set::merged(&result.to_string()).ok_or(SetError::ServerFail)?;
    set::add_not_destroyed(&merged, bad).ok_or(SetError::ServerFail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_precondition_is_checked_against_the_scoped_state() {
        let initial = mailbox_snapshot(r#"{"accountId":"12","state":"0"}"#, 12).unwrap();
        for (token, expected) in [
            ("null", Ok(())),
            (r#""0""#, Ok(())),
            (r#""00""#, Err(SetError::StateMismatch)),
            (r#""""#, Err(SetError::StateMismatch)),
        ] {
            let raw = format!(r#"{{"accountId":"12","ifInState":{token},"destroy":["5"]}}"#);
            let request = classify_locked_call("Mailbox/set", &raw, "m").unwrap();
            assert!(matches!(request.args, MailboxSetArgs::Valid { .. }));
            assert_eq!(
                set::check_state(request.if_in_state.as_deref(), &initial),
                expected
            );
        }
        let bad = classify_locked_call("Mailbox/set", r#"{"ifInState":0}"#, "m").unwrap();
        assert!(matches!(bad.args, MailboxSetArgs::Invalid(_)));
        assert!(mailbox_snapshot(r#"{"accountId":"13","state":"0"}"#, 12).is_err());
        assert!(mailbox_snapshot(r#"{"accountId":"12","state":null}"#, 12).is_err());
    }

    #[test]
    fn mailbox_replies_require_the_exact_account_id_and_string_state() {
        for raw in [
            r#"{"accountId":12,"state":"0","newState":"1"}"#,
            r#"{"accountId":"012","state":"0","newState":"1"}"#,
            r#"{"accountId":"13","state":"0","newState":"1"}"#,
            r#"{"state":"0","newState":"1"}"#,
            r#"{"accountId":"12","state":0,"newState":1}"#,
            r#"{"accountId":"12"}"#,
        ] {
            assert_eq!(mailbox_snapshot(raw, 12), Err(SetError::ServerFail));
            assert_eq!(
                mailbox_response(raw, 12, "0".into(), false, &[]),
                Err(SetError::ServerFail)
            );
        }
    }

    #[test]
    fn identity_cannot_use_a_mailbox_state_token() {
        let raw = r#"{"accountId":"12","ifInState":"0","update":{"a1":{"name":"Alias"}}}"#;
        let identity = classify_locked_call("Identity/set", raw, "i").unwrap();
        assert!(matches!(
            identity.args,
            MailboxSetArgs::Invalid(msg) if msg == "Identity/set does not support ifInState"
        ));
        let raw = r#"{"accountId":"12","ifInState":null}"#;
        let identity = classify_locked_call("Identity/set", raw, "i").unwrap();
        assert_eq!(identity.method, "Identity/set");
        assert!(matches!(identity.args, MailboxSetArgs::Valid { .. }));
    }

    #[test]
    fn mailbox_batch_uses_the_precondition_snapshot_even_after_several_phases() {
        let raw = r#"{"accountId":"12","oldState":"3","newState":"4","destroyed":["5"]}"#;
        let result = mailbox_response(raw, 12, "1".into(), false, &["bad".into()]).unwrap();
        let value: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(value["oldState"], "1");
        assert_eq!(value["newState"], "4");
        assert_eq!(value["notDestroyed"]["bad"]["type"], "notFound");
        assert_eq!(
            mailbox_response("{}", 12, "0".into(), true, &[]).unwrap(),
            r#"{"accountId":"12","newState":"0","oldState":"0"}"#
        );
        assert!(mailbox_response("{}", 12, "0".into(), false, &[]).is_err());
    }
}
