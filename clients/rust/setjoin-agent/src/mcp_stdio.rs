use crate::auth::AuthedClient;
use crate::error::CliError;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub fn run_stdio_bridge<R: BufRead, W: Write>(
    client: &mut AuthedClient,
    mut reader: R,
    mut writer: W,
) -> Result<(), CliError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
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

        let rpc_id = parsed.get("id").cloned();
        let is_notification =
            rpc_id.is_none() || (rpc_id == Some(Value::Null) && is_notification_method(&parsed));

        let resp = match client.request(
            "POST",
            "/mcp",
            &[("Accept", "application/json, text/event-stream")],
            Some(("application/json", trimmed.as_bytes())),
        ) {
            Ok(r) => r,
            Err(err) => {
                if !is_notification {
                    write_json_line(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id.unwrap_or(Value::Null),
                            "error": { "code": -32000, "message": err.to_string() }
                        }),
                    )?;
                }
                continue;
            }
        };

        if resp.status == 202 {
            continue;
        }

        if !(200..300).contains(&resp.status) {
            let body_text = String::from_utf8_lossy(&resp.body).into_owned();
            if !is_notification {
                write_json_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id.unwrap_or(Value::Null),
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

        if resp.content_type.starts_with("text/event-stream") {
            let sse_text = String::from_utf8_lossy(&resp.body);
            for event_json in parse_sse_json_events(&sse_text)? {
                write_json_line(&mut writer, &event_json)?;
            }
        } else if !resp.body.is_empty() {
            let val: Value = serde_json::from_slice(&resp.body)?;
            write_json_line(&mut writer, &val)?;
        }
    }
    Ok(())
}

fn is_notification_method(val: &Value) -> bool {
    val.get("method")
        .and_then(Value::as_str)
        .is_some_and(|m| m.starts_with("notifications/"))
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

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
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
