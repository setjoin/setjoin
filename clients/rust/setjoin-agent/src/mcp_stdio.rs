use crate::auth::AuthedClient;
use crate::error::CliError;
use crate::http::MAX_RESPONSE_BYTES;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};

pub fn run_stdio_bridge<R: BufRead, W: Write>(
    client: &mut AuthedClient,
    mut reader: R,
    mut writer: W,
) -> Result<(), CliError> {
    let mut line = Vec::new();
    loop {
        line.clear();
        // Bound the frame (including any ID echoed in an error) plus CRLF.
        let n = reader
            .by_ref()
            .take(MAX_RESPONSE_BYTES + 2)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        let frame = line.strip_suffix(b"\n").unwrap_or(&line);
        if frame.strip_suffix(b"\r").unwrap_or(frame).len() as u64 > MAX_RESPONSE_BYTES {
            return Err(CliError::InvalidArgs("MCP frame exceeds 8 MiB".into()));
        }
        let trimmed = frame.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_slice(trimmed) {
            Ok(v) => v,
            Err(_) => {
                write_json_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": "Parse error" }
                    }),
                )?;
                continue;
            }
        };

        let Some(kind) = message_kind(&parsed) else {
            write_json_line(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0", "id": null,
                    "error": { "code": -32600, "message": "Invalid Request" }
                }),
            )?;
            continue;
        };
        let expects_reply = kind == MessageKind::Request;

        let resp = match client.request(
            "POST",
            "/mcp",
            &[("Accept", "application/json, text/event-stream")],
            Some(("application/json", trimmed)),
        ) {
            Ok(r) => r,
            Err(err @ CliError::ResponseTooLarge) => return Err(err),
            Err(err) => {
                if expects_reply {
                    write_json_line(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": parsed["id"],
                            "error": { "code": -32000, "message": err.to_string() }
                        }),
                    )?;
                }
                continue;
            }
        };

        if !(200..300).contains(&resp.status) {
            let body_text = String::from_utf8_lossy(&resp.body).into_owned();
            if expects_reply {
                write_json_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": parsed["id"],
                        "error": {
                            "code": -32000,
                            "message": format!("HTTP {} from /mcp", resp.status),
                            "data": { "status": resp.status, "body": body_text }
                        }
                    }),
                )?;
            } else {
                let _ = writeln!(
                    std::io::stderr(),
                    "mcp-stdio HTTP {}: {}",
                    resp.status,
                    body_text
                );
            }
            continue;
        }

        if !expects_reply {
            continue;
        }

        let messages = if resp.status == 202 || resp.body.is_empty() {
            Vec::new()
        } else if resp.content_type.split(';').next().map(str::trim) == Some("text/event-stream") {
            let sse_text = std::str::from_utf8(&resp.body)
                .map_err(|_| CliError::Http("invalid UTF-8 in MCP event stream".into()))?;
            parse_sse_json_events(sse_text)?
        } else {
            vec![serde_json::from_slice(&resp.body)?]
        };
        // Validate the complete stream before emitting even the first event.
        let mut answered = false;
        for message in &messages {
            match message_kind(message) {
                Some(MessageKind::Response) if !answered && message["id"] == parsed["id"] => {
                    answered = true;
                }
                Some(MessageKind::Request | MessageKind::Notification) => {}
                _ => return Err(CliError::Http("invalid MCP response".into())),
            }
        }
        if !answered {
            write_json_line(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0", "id": parsed["id"],
                    "error": { "code": -32000, "message": "Missing MCP response" }
                }),
            )?;
            continue;
        }
        for message in messages {
            write_json_line(&mut writer, &message)?;
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum MessageKind {
    Request,
    Notification,
    Response,
}

fn message_kind(val: &Value) -> Option<MessageKind> {
    if val.get("jsonrpc")?.as_str()? != "2.0" {
        return None;
    }
    let id = val.get("id");
    let valid_id = id.is_some_and(|v| v.is_string() || v.is_i64() || v.is_u64());
    if let Some(method) = val.get("method") {
        let method = method.as_str()?;
        if method.trim().is_empty()
            || val.get("params").is_some_and(|v| !v.is_object())
            || val.get("result").is_some()
            || val.get("error").is_some()
        {
            return None;
        }
        if id.is_none() || (id == Some(&Value::Null) && method.starts_with("notifications/")) {
            return Some(MessageKind::Notification);
        }
        return valid_id.then_some(MessageKind::Request);
    }
    if !valid_id || val.get("params").is_some() {
        return None;
    }
    match (val.get("result"), val.get("error")) {
        (Some(Value::Object(_)), None) => Some(MessageKind::Response),
        (None, Some(error)) if error["code"].is_i64() && error["message"].is_string() => {
            Some(MessageKind::Response)
        }
        _ => None,
    }
}

fn write_json_line<W: Write>(writer: &mut W, val: &Value) -> Result<(), CliError> {
    serde_json::to_writer(&mut *writer, val)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

pub fn parse_sse_json_events(raw: &str) -> Result<Vec<Value>, CliError> {
    let mut events = Vec::new();
    let mut data_lines: Vec<String> = Vec::new();

    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalized.lines() {
        if line.is_empty() {
            flush_sse_event(&mut data_lines, &mut events)?;
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(value.to_owned());
        }
    }
    flush_sse_event(&mut data_lines, &mut events)?;
    Ok(events)
}

fn flush_sse_event(data_lines: &mut Vec<String>, out: &mut Vec<Value>) -> Result<(), CliError> {
    if data_lines.is_empty() {
        return Ok(());
    }
    let joined = data_lines.join("\n");
    data_lines.clear();
    let trimmed = joined.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(());
    }
    let val: Value = serde_json::from_str(trimmed)?;
    out.push(val);
    Ok(())
}
