use crate::auth::AuthedClient;
use crate::error::CliError;
use serde_json::{json, Map, Value};
use std::fs;

pub fn dispatch_domain(
    client: &mut AuthedClient,
    domain: &str,
    args: &[String],
) -> Result<Value, CliError> {
    if domain == "action-status" {
        return cmd_action_status(client, args);
    }
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliError::InvalidArgs(format!(
            "missing subcommand for '{domain}'"
        )));
    };
    match (domain, sub.as_str()) {
        ("mail", "search") => cmd_mail_search(client, rest),
        ("mail", "thread") => cmd_mail_thread(client, rest),
        ("mail", "upsert-draft") => cmd_mail_upsert_draft(client, rest),
        ("mail", "organize") => cmd_mail_organize(client, rest),
        ("mail", "send") => cmd_mail_send(client, rest),
        ("mail", "trash") => cmd_mail_trash(client, rest),

        ("calendar", "list") => cmd_calendar_list(client, rest),
        ("calendar", "get") => cmd_calendar_get(client, rest),
        ("calendar", "freebusy") => cmd_calendar_freebusy(client, rest),
        ("calendar", "propose-mutate") => cmd_calendar_propose_mutate(client, rest),

        ("drive", "search") => cmd_drive_search(client, rest),
        ("drive", "read-text") => cmd_drive_read_text(client, rest),
        ("drive", "write-draft") => cmd_drive_write_draft(client, rest),
        ("drive", "share") => cmd_drive_share(client, rest),
        ("drive", "delete") => cmd_drive_delete(client, rest),

        ("chat", "channels") => cmd_chat_channels(client, rest),
        ("chat", "messages") => cmd_chat_messages(client, rest),
        ("chat", "post-message") => cmd_chat_post_message(client, rest),

        _ => Err(CliError::InvalidArgs(format!(
            "unknown command '{domain} {sub}'"
        ))),
    }
}

fn execute_api_json(
    client: &mut AuthedClient,
    method: &str,
    path_and_query: &str,
    body: Option<&Value>,
) -> Result<Value, CliError> {
    let encoded;
    let payload = match body {
        Some(v) => {
            encoded = serde_json::to_vec(v)?;
            Some(("application/json", encoded.as_slice()))
        }
        None => None,
    };
    let resp = client.request(
        method,
        path_and_query,
        &[("Accept", "application/json")],
        payload,
    )?;

    if resp.status == 202 {
        let raw: Value = serde_json::from_slice(&resp.body)?;
        return normalize_confirmation_required(&raw);
    }
    if !(200..300).contains(&resp.status) {
        return Err(CliError::Api {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    if resp.body.is_empty() {
        return Ok(json!({ "ok": true }));
    }
    Ok(serde_json::from_slice(&resp.body)?)
}

fn normalize_confirmation_required(raw: &Value) -> Result<Value, CliError> {
    let pick = |snake: &str, camel: &str| -> Value {
        raw.get(snake)
            .or_else(|| raw.get(camel))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let action_id = pick("action_id", "actionId");
    let confirm_url = pick("confirm_url", "confirmUrl");
    if raw
        .get("status")
        .is_some_and(|s| s != "confirmation_required")
        || [&action_id, &confirm_url, &raw["summary"]]
            .iter()
            .any(|v| v.as_str().is_none_or(|s| s.trim().is_empty()))
    {
        return Err(CliError::Http("invalid confirmation response".into()));
    }
    Ok(json!({
        "status": "confirmation_required",
        "action_id": action_id,
        "confirm_url": confirm_url,
        "expires_at": pick("expires_at", "expiresAt"),
        "summary": raw.get("summary").cloned().unwrap_or(Value::Null),
        "tool_name": pick("tool_name", "toolName"),
        "required_scope": pick("required_scope", "requiredScope"),
        "payload_sha256": pick("payload_sha256", "payloadSha256"),
    }))
}

fn cmd_mail_search(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut obj = Map::new();
    insert_opt_str(&mut obj, "query", p.take_str(&["--query", "-q"]));
    insert_opt_str(&mut obj, "from", p.take_str(&["--from"]));
    insert_opt_str(&mut obj, "subject", p.take_str(&["--subject"]));
    insert_opt_str(&mut obj, "folder", p.take_str(&["--folder"]));
    insert_opt_bool(&mut obj, "unreadOnly", p.take_opt_bool(&["--unread-only"])?);
    insert_opt_bool(
        &mut obj,
        "hasAttachment",
        p.take_opt_bool(&["--has-attachment"])?,
    );
    insert_opt_str(&mut obj, "after", p.take_str(&["--after"]));
    insert_opt_str(&mut obj, "before", p.take_str(&["--before"]));
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    insert_opt_i32(&mut obj, "limit", p.take_limit()?);
    insert_opt_i32(&mut obj, "offset", p.take_offset()?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/mail/search",
        Some(&Value::Object(obj)),
    )
}

fn cmd_mail_thread(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let thread_id = p.take_required_str(&["--thread-id"], "threadId")?;
    let mailbox_id = p.take_i64(&["--mailbox-id"])?;
    p.ensure_empty()?;
    let mut q = QueryBuilder::new();
    q.opt_i64("mailboxId", mailbox_id);
    let path = q.finish(&format!(
        "/api/v1/agent/mail/threads/{}",
        encode_segment(&thread_id)
    ));
    execute_api_json(client, "GET", &path, None)
}

fn cmd_mail_upsert_draft(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut obj = Map::new();
    insert_opt_str(&mut obj, "draftId", p.take_str(&["--draft-id"]));
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    insert_opt_addrs(&mut obj, "to", p.take_multi(&["--to"]))?;
    insert_opt_addrs(&mut obj, "cc", p.take_multi(&["--cc"]))?;
    insert_opt_addrs(&mut obj, "bcc", p.take_multi(&["--bcc"]))?;
    insert_opt_str(&mut obj, "subject", p.take_str(&["--subject"]));
    insert_opt_str(&mut obj, "bodyText", p.take_str(&["--body-text", "--body"]));
    insert_opt_str(&mut obj, "inReplyTo", p.take_str(&["--in-reply-to"]));
    insert_opt_str(&mut obj, "references", p.take_str(&["--references"]));
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/mail/drafts",
        Some(&Value::Object(obj)),
    )
}

fn cmd_mail_organize(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let message_ids = p.take_multi(&["--message-id", "--message-ids"]);
    if message_ids.is_empty() {
        return Err(CliError::InvalidArgs(
            "mail organize requires at least one --message-id".into(),
        ));
    }
    let mut obj = Map::new();
    obj.insert("messageIds".into(), json!(message_ids));
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    insert_opt_bool(&mut obj, "markRead", p.take_opt_bool(&["--mark-read"])?);
    insert_opt_bool(&mut obj, "flagged", p.take_opt_bool(&["--flagged"])?);
    let add_tags = p.take_multi(&["--add-tag", "--add-tags"]);
    if !add_tags.is_empty() {
        obj.insert("addTags".into(), json!(add_tags));
    }
    let remove_tags = p.take_multi(&["--remove-tag", "--remove-tags"]);
    if !remove_tags.is_empty() {
        obj.insert("removeTags".into(), json!(remove_tags));
    }
    insert_opt_str(&mut obj, "moveToFolder", p.take_str(&["--move-to-folder"]));
    insert_opt_bool(&mut obj, "archive", p.take_opt_bool(&["--archive"])?);
    insert_opt_str(&mut obj, "snoozeUntil", p.take_str(&["--snooze-until"]));
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/mail/organize",
        Some(&Value::Object(obj)),
    )
}

fn cmd_mail_send(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut obj = Map::new();
    insert_opt_str(&mut obj, "draftId", p.take_str(&["--draft-id"]));
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    insert_opt_str(
        &mut obj,
        "fromEmail",
        p.take_str(&["--from-email", "--from"]),
    );
    insert_opt_addrs(&mut obj, "to", p.take_multi(&["--to"]))?;
    insert_opt_addrs(&mut obj, "cc", p.take_multi(&["--cc"]))?;
    insert_opt_addrs(&mut obj, "bcc", p.take_multi(&["--bcc"]))?;
    insert_opt_str(&mut obj, "subject", p.take_str(&["--subject"]));
    insert_opt_str(&mut obj, "bodyText", p.take_str(&["--body-text", "--body"]));
    insert_opt_str(&mut obj, "inReplyTo", p.take_str(&["--in-reply-to"]));
    insert_opt_str(&mut obj, "references", p.take_str(&["--references"]));
    insert_opt_i32(&mut obj, "ttlSeconds", p.take_i32(&["--ttl-seconds"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/mail/send",
        Some(&Value::Object(obj)),
    )
}

fn cmd_mail_trash(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let message_ids = p.take_multi(&["--message-id", "--message-ids"]);
    if message_ids.is_empty() {
        return Err(CliError::InvalidArgs(
            "mail trash requires at least one --message-id".into(),
        ));
    }
    let mut obj = Map::new();
    obj.insert("messageIds".into(), json!(message_ids));
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    insert_opt_i32(&mut obj, "ttlSeconds", p.take_i32(&["--ttl-seconds"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/mail/trash",
        Some(&Value::Object(obj)),
    )
}

fn cmd_calendar_list(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut q = QueryBuilder::new();
    q.opt_i64("calendarId", p.take_i64(&["--calendar-id"])?);
    q.opt_str("ownerEmail", p.take_str(&["--owner-email"]));
    q.opt_i64("mailboxId", p.take_i64(&["--mailbox-id"])?);
    q.opt_str("after", p.take_str(&["--after", "--start"]));
    q.opt_str("before", p.take_str(&["--before", "--end"]));
    q.opt_str("query", p.take_str(&["--query", "-q"]));
    q.opt_i32("limit", p.take_limit()?);
    q.opt_i32("offset", p.take_offset()?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "GET",
        &q.finish("/api/v1/agent/calendar/list"),
        None,
    )
}

fn cmd_calendar_get(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let event_id = p.take_required_str(&["--event-id"], "eventId")?;
    let mut q = QueryBuilder::new();
    q.opt_str("ownerEmail", p.take_str(&["--owner-email"]));
    q.opt_i64("mailboxId", p.take_i64(&["--mailbox-id"])?);
    p.ensure_empty()?;
    let path = q.finish(&format!(
        "/api/v1/agent/calendar/events/{}",
        encode_segment(&event_id)
    ));
    execute_api_json(client, "GET", &path, None)
}

fn cmd_calendar_freebusy(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let start = p
        .take_str(&["--start"])
        .ok_or_else(|| CliError::InvalidArgs("calendar freebusy requires --start".into()))?;
    let end = p
        .take_str(&["--end"])
        .ok_or_else(|| CliError::InvalidArgs("calendar freebusy requires --end".into()))?;
    let mut obj = Map::new();
    obj.insert("start".into(), json!(start));
    obj.insert("end".into(), json!(end));
    let emails = p.take_multi(&["--email", "--emails"]);
    if !emails.is_empty() {
        obj.insert("emails".into(), json!(emails));
    }
    let cal_ids = p.take_multi_i64(&["--calendar-id", "--calendar-ids"])?;
    if !cal_ids.is_empty() {
        obj.insert("calendarIds".into(), json!(cal_ids));
    }
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/calendar/freebusy",
        Some(&Value::Object(obj)),
    )
}

fn cmd_calendar_propose_mutate(
    client: &mut AuthedClient,
    args: &[String],
) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let action = p
        .take_choice("--action", &["create", "update", "delete", "cancel"])?
        .ok_or_else(|| CliError::InvalidArgs("calendar propose-mutate requires --action".into()))?;
    let mut obj = Map::new();
    obj.insert("action".into(), json!(action));
    insert_opt_str(&mut obj, "eventId", p.take_str(&["--event-id"]));
    insert_opt_str(&mut obj, "calendarId", p.take_str(&["--calendar-id"]));
    insert_opt_i64(&mut obj, "mailboxId", p.take_i64(&["--mailbox-id"])?);
    insert_opt_str(&mut obj, "delegatedFrom", p.take_str(&["--delegated-from"]));
    insert_opt_str(&mut obj, "title", p.take_str(&["--title"]));
    insert_opt_str(&mut obj, "description", p.take_str(&["--description"]));
    insert_opt_str(&mut obj, "location", p.take_str(&["--location"]));
    insert_opt_str(&mut obj, "start", p.take_str(&["--start"]));
    insert_opt_str(&mut obj, "end", p.take_str(&["--end"]));
    insert_opt_bool(&mut obj, "allDay", p.take_opt_bool(&["--all-day"])?);
    insert_opt_str(&mut obj, "timezone", p.take_str(&["--timezone"]));
    insert_opt_str(&mut obj, "status", p.take_str(&["--status"]));
    insert_opt_str(
        &mut obj,
        "freeBusyStatus",
        p.take_str(&["--free-busy-status"]),
    );
    insert_opt_str(&mut obj, "privacy", p.take_str(&["--privacy"]));
    insert_opt_str(
        &mut obj,
        "recurrenceRule",
        p.take_str(&["--recurrence-rule"]),
    );
    let attendees = p.take_multi(&["--attendee", "--attendees"]);
    if !attendees.is_empty() {
        let parsed: Vec<Value> = attendees.iter().map(|s| parse_address_json(s)).collect();
        obj.insert("attendees".into(), Value::Array(parsed));
    }
    insert_opt_i32(&mut obj, "ttlSeconds", p.take_i32(&["--ttl-seconds"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/calendar/events",
        Some(&Value::Object(obj)),
    )
}

fn cmd_drive_search(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut obj = Map::new();
    insert_opt_str(&mut obj, "query", p.take_str(&["--query", "-q"]));
    insert_opt_i64(&mut obj, "spaceId", p.take_i64(&["--space-id"])?);
    insert_opt_i32(&mut obj, "limit", p.take_limit()?);
    insert_opt_i32(&mut obj, "offset", p.take_offset()?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/drive/search",
        Some(&Value::Object(obj)),
    )
}

fn cmd_drive_read_text(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let node_id = p.take_required_str(&["--node-id"], "nodeId")?;
    let version_id = p.take_i64(&["--version-id"])?;
    p.ensure_empty()?;
    let mut q = QueryBuilder::new();
    q.opt_i64("versionId", version_id);
    let path = q.finish(&format!(
        "/api/v1/agent/drive/files/{}/text",
        encode_segment(&node_id)
    ));
    execute_api_json(client, "GET", &path, None)
}

fn cmd_drive_write_draft(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let content = match (p.take_str(&["--content"]), p.take_str(&["--content-file"])) {
        (Some(c), None) => c,
        (None, Some(path)) => fs::read_to_string(&path)?,
        (Some(_), Some(_)) => {
            return Err(CliError::InvalidArgs(
                "pass either --content or --content-file, not both".into(),
            ))
        }
        (None, None) => {
            return Err(CliError::InvalidArgs(
                "drive write-draft requires --content or --content-file".into(),
            ))
        }
    };
    let mut obj = Map::new();
    insert_opt_i64(&mut obj, "spaceId", p.take_i64(&["--space-id"])?);
    insert_opt_i64(&mut obj, "parentId", p.take_i64(&["--parent-id"])?);
    insert_opt_str(&mut obj, "nodeId", p.take_str(&["--node-id"]));
    insert_opt_str(&mut obj, "name", p.take_str(&["--name"]));
    insert_opt_str(&mut obj, "contentType", p.take_str(&["--content-type"]));
    obj.insert("content".into(), json!(content));
    insert_opt_str(
        &mut obj,
        "baseVersionId",
        p.take_str(&["--base-version-id"]),
    );
    insert_opt_str(&mut obj, "note", p.take_str(&["--note"]));
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/drive/drafts",
        Some(&Value::Object(obj)),
    )
}

fn cmd_drive_share(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let space_id = p
        .take_i64(&["--space-id"])?
        .ok_or_else(|| CliError::InvalidArgs("drive share requires --space-id".into()))?;
    let role = p
        .take_choice("--role", &["manager", "editor", "viewer"])?
        .ok_or_else(|| CliError::InvalidArgs("drive share requires --role".into()))?;
    let mut obj = Map::new();
    obj.insert("spaceId".into(), json!(space_id));
    insert_opt_str(&mut obj, "folderNodeId", p.take_str(&["--folder-node-id"]));
    let email = p.take_str(&["--grantee-email"]);
    let user_id = p.take_i64(&["--grantee-user-id"])?;
    if email.is_some() && user_id.is_some() {
        return Err(CliError::InvalidArgs(
            "pass either --grantee-email or --grantee-user-id, not both".into(),
        ));
    }
    insert_opt_str(&mut obj, "granteeEmail", email);
    insert_opt_i64(&mut obj, "granteeUserId", user_id);
    obj.insert("role".into(), json!(role));
    insert_opt_i32(&mut obj, "ttlSeconds", p.take_i32(&["--ttl-seconds"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/drive/share",
        Some(&Value::Object(obj)),
    )
}

fn cmd_drive_delete(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let node_id = p.take_required_str(&["--node-id"], "nodeId")?;
    let mut obj = Map::new();
    obj.insert("nodeId".into(), json!(node_id));
    insert_opt_i64(&mut obj, "spaceId", p.take_i64(&["--space-id"])?);
    insert_opt_bool(&mut obj, "permanent", p.take_opt_bool(&["--permanent"])?);
    insert_opt_i32(&mut obj, "ttlSeconds", p.take_i32(&["--ttl-seconds"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/drive/delete",
        Some(&Value::Object(obj)),
    )
}

fn cmd_chat_channels(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut q = QueryBuilder::new();
    q.opt_str("query", p.take_str(&["--query", "-q"]));
    q.opt_i32("limit", p.take_limit()?);
    q.opt_i32("offset", p.take_offset()?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "GET",
        &q.finish("/api/v1/agent/chat/channels"),
        None,
    )
}

fn cmd_chat_messages(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let channel_id = p.take_required_str(&["--channel-id"], "channelId")?;
    let mut q = QueryBuilder::new();
    q.opt_i64("beforeSeq", p.take_i64(&["--before-seq"])?);
    q.opt_i64("aroundSeq", p.take_i64(&["--around-seq"])?);
    q.opt_i32("limit", p.take_limit()?);
    p.ensure_empty()?;
    let path = q.finish(&format!(
        "/api/v1/agent/chat/channels/{}/messages",
        encode_segment(&channel_id)
    ));
    execute_api_json(client, "GET", &path, None)
}

fn cmd_chat_post_message(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let mut obj = Map::new();
    insert_opt_str(
        &mut obj,
        "action",
        p.take_choice("--action", &["post", "edit", "delete"])?,
    );
    insert_opt_str(&mut obj, "channelId", p.take_str(&["--channel-id"]));
    insert_opt_str(&mut obj, "messageId", p.take_str(&["--message-id"]));
    insert_opt_str(
        &mut obj,
        "parentMessageId",
        p.take_str(&["--parent-message-id"]),
    );
    insert_opt_str(&mut obj, "body", p.take_str(&["--body"]));
    insert_opt_i32(&mut obj, "ttlSeconds", p.take_i32(&["--ttl-seconds"])?);
    p.ensure_empty()?;
    execute_api_json(
        client,
        "POST",
        "/api/v1/agent/chat/messages",
        Some(&Value::Object(obj)),
    )
}

fn cmd_action_status(client: &mut AuthedClient, args: &[String]) -> Result<Value, CliError> {
    let mut p = ArgBag::parse(args)?;
    let action_id = p.take_required_str(&["--action-id"], "actionId")?;
    p.ensure_empty()?;
    let path = format!("/api/v1/agent/actions/{}", encode_segment(&action_id));
    execute_api_json(client, "GET", &path, None)
}

struct ArgBag {
    kv: Vec<(String, String)>,
    bare_flags: Vec<String>,
    positionals: Vec<String>,
    duplicate: Option<String>,
}

impl ArgBag {
    fn parse(args: &[String]) -> Result<Self, CliError> {
        let mut kv = Vec::new();
        let mut bare_flags = Vec::new();
        let mut positionals = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if let Some((k, v)) = arg.split_once('=') {
                if k.starts_with('-') {
                    kv.push((k.to_owned(), v.to_owned()));
                    i += 1;
                    continue;
                }
            }
            if arg.starts_with('-') {
                match args.get(i + 1) {
                    Some(next) if !next.starts_with("--") && next != "-q" && next != "-h" => {
                        kv.push((arg.clone(), next.clone()));
                        i += 2;
                    }
                    _ => {
                        bare_flags.push(arg.clone());
                        i += 1;
                    }
                }
            } else {
                positionals.push(arg.clone());
                i += 1;
            }
        }
        Ok(Self {
            kv,
            bare_flags,
            positionals,
            duplicate: None,
        })
    }

    fn take_str(&mut self, names: &[&str]) -> Option<String> {
        let mut matches = self
            .kv
            .iter()
            .enumerate()
            .filter(|(_, (k, _))| names.contains(&k.as_str()));
        let (index, _) = matches.next()?;
        if let Some((_, (flag, _))) = matches.next() {
            self.duplicate = Some(flag.clone());
        }
        Some(self.kv.remove(index).1)
    }

    fn take_choice(&mut self, flag: &str, choices: &[&str]) -> Result<Option<String>, CliError> {
        let value = self.take_str(&[flag]);
        if value.as_deref().is_some_and(|v| !choices.contains(&v)) {
            return Err(CliError::InvalidArgs(format!("invalid {flag} value")));
        }
        Ok(value)
    }

    fn take_required_str(&mut self, names: &[&str], label: &str) -> Result<String, CliError> {
        self.take_str(names)
            .or_else(|| (!self.positionals.is_empty()).then(|| self.positionals.remove(0)))
            .filter(|v| !matches!(v.trim(), "" | "." | ".."))
            .ok_or_else(|| CliError::InvalidArgs(format!("{label} is required")))
    }

    fn take_multi(&mut self, names: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        self.kv.retain(|(k, v)| {
            if names.contains(&k.as_str()) {
                out.push(v.clone());
                false
            } else {
                true
            }
        });
        out
    }

    fn take_i64(&mut self, names: &[&str]) -> Result<Option<i64>, CliError> {
        match self.take_str(names) {
            Some(s) => s
                .trim()
                .parse::<i64>()
                .map(Some)
                .map_err(|_| CliError::InvalidArgs(format!("expected integer, got '{s}'"))),
            None => Ok(None),
        }
    }

    fn take_multi_i64(&mut self, names: &[&str]) -> Result<Vec<i64>, CliError> {
        let mut out = Vec::new();
        for s in self.take_multi(names) {
            let v = s
                .trim()
                .parse::<i64>()
                .map_err(|_| CliError::InvalidArgs(format!("expected integer, got '{s}'")))?;
            out.push(v);
        }
        Ok(out)
    }

    fn take_i32(&mut self, names: &[&str]) -> Result<Option<i32>, CliError> {
        match self.take_str(names) {
            Some(s) => {
                s.trim().parse::<i32>().map(Some).map_err(|_| {
                    CliError::InvalidArgs(format!("expected 32-bit integer, got '{s}'"))
                })
            }
            None => Ok(None),
        }
    }

    fn take_limit(&mut self) -> Result<Option<i32>, CliError> {
        let limit = self.take_i32(&["--limit"])?;
        if limit.is_some_and(|n| !(1..=25).contains(&n)) {
            return Err(CliError::InvalidArgs("--limit must be 1..25".into()));
        }
        Ok(limit)
    }

    fn take_offset(&mut self) -> Result<Option<i32>, CliError> {
        let offset = self.take_i32(&["--offset"])?;
        if offset.is_some_and(|n| n < 0) {
            return Err(CliError::InvalidArgs("--offset cannot be negative".into()));
        }
        Ok(offset)
    }

    fn take_opt_bool(&mut self, names: &[&str]) -> Result<Option<bool>, CliError> {
        if let Some(s) = self.take_str(names) {
            return match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Ok(Some(true)),
                "false" | "0" | "no" => Ok(Some(false)),
                _ => Err(CliError::InvalidArgs(format!(
                    "expected boolean, got '{s}'"
                ))),
            };
        }
        let mut seen = false;
        self.bare_flags.retain(|f| {
            if names.contains(&f.as_str()) {
                seen = true;
                false
            } else {
                true
            }
        });
        Ok(if seen { Some(true) } else { None })
    }

    fn ensure_empty(&self) -> Result<(), CliError> {
        if let Some(flag) = &self.duplicate {
            return Err(CliError::InvalidArgs(format!("duplicate flag '{flag}'")));
        }
        if let Some((k, _)) = self.kv.first() {
            return Err(CliError::InvalidArgs(format!("unknown flag '{k}'")));
        }
        if let Some(f) = self.bare_flags.first() {
            return Err(CliError::InvalidArgs(format!("unknown flag '{f}'")));
        }
        if let Some(pos) = self.positionals.first() {
            return Err(CliError::InvalidArgs(format!(
                "unexpected positional argument '{pos}'"
            )));
        }
        Ok(())
    }
}

struct QueryBuilder {
    pairs: Vec<(String, String)>,
}

impl QueryBuilder {
    fn new() -> Self {
        Self { pairs: Vec::new() }
    }
    fn opt_str(&mut self, k: &str, v: Option<String>) {
        if let Some(val) = v {
            self.pairs.push((k.to_owned(), val));
        }
    }
    fn opt_i64(&mut self, k: &str, v: Option<i64>) {
        if let Some(val) = v {
            self.pairs.push((k.to_owned(), val.to_string()));
        }
    }
    fn opt_i32(&mut self, k: &str, v: Option<i32>) {
        if let Some(val) = v {
            self.pairs.push((k.to_owned(), val.to_string()));
        }
    }
    fn finish(&self, base_path: &str) -> String {
        if self.pairs.is_empty() {
            return base_path.to_owned();
        }
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.pairs {
            ser.append_pair(k, v);
        }
        format!("{base_path}?{}", ser.finish())
    }
}

fn encode_segment(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn parse_address_json(raw: &str) -> Value {
    let trimmed = raw.trim();
    if let Some(lt) = trimmed.rfind('<') {
        if let Some(gt) = trimmed[lt..].find('>') {
            let name = trimmed[..lt].trim().trim_matches('"').trim();
            let email = trimmed[lt + 1..lt + gt].trim();
            if name.is_empty() {
                return json!({ "email": email });
            }
            return json!({ "name": name, "email": email });
        }
    }
    json!({ "email": trimmed })
}

fn insert_opt_str(obj: &mut Map<String, Value>, key: &str, val: Option<String>) {
    if let Some(v) = val {
        obj.insert(key.to_owned(), Value::String(v));
    }
}

fn insert_opt_i64(obj: &mut Map<String, Value>, key: &str, val: Option<i64>) {
    if let Some(v) = val {
        obj.insert(key.to_owned(), json!(v));
    }
}

fn insert_opt_i32(obj: &mut Map<String, Value>, key: &str, val: Option<i32>) {
    if let Some(v) = val {
        obj.insert(key.to_owned(), json!(v));
    }
}

fn insert_opt_bool(obj: &mut Map<String, Value>, key: &str, val: Option<bool>) {
    if let Some(v) = val {
        obj.insert(key.to_owned(), json!(v));
    }
}

fn insert_opt_addrs(
    obj: &mut Map<String, Value>,
    key: &str,
    vals: Vec<String>,
) -> Result<(), CliError> {
    if !vals.is_empty() {
        let parsed: Vec<Value> = vals.iter().map(|s| parse_address_json(s)).collect();
        obj.insert(key.to_owned(), Value::Array(parsed));
    }
    Ok(())
}
