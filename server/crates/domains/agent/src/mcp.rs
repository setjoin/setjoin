//! Stateless Streamable HTTP MCP JSON-RPC shell (`ProtocolSurface::Agent` ONLY).
use crate::record_agent_audit;
use serde_json::{json, Value};
use setjoin_authz::principals::{AgentPrincipal, TxFactory};
use setjoin_edge_contract::generated::AgentMeResponse;

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpDispatch {
    JsonResponse(Value),
    Accepted,
}

pub fn agent_me(agent: &AgentPrincipal) -> AgentMeResponse {
    AgentMeResponse {
        user_id: agent.user().get(),
        grant_id: agent.grant_id().to_owned(),
        client_id: agent.client_id().to_owned(),
        token_kind: agent.token_kind().to_owned(),
        scopes: agent.scopes().iter().cloned().collect(),
        allow_delegated_mailboxes: agent.allow_delegated_mailboxes(),
    }
}

pub async fn handle_jsonrpc(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    client_ip: &str,
    body: &[u8],
) -> McpDispatch {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        let _ = record_agent_audit(
            tx,
            agent,
            "mcp.parse",
            None,
            &[],
            "error",
            &json!({"code": -32700}),
            client_ip,
        )
        .await;
        return McpDispatch::JsonResponse(rpc_error(Value::Null, -32700, "Parse error"));
    };

    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return McpDispatch::JsonResponse(rpc_error(
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return McpDispatch::JsonResponse(rpc_error(
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    };
    let id = req.get("id").cloned();

    // JSON-RPC notifications omit `id`.
    if id.is_none() || id == Some(Value::Null) && method.starts_with("notifications/") {
        if method == "notifications/initialized" {
            let _ = record_agent_audit(
                tx,
                agent,
                "notifications/initialized",
                None,
                &[],
                "ok",
                &json!({}),
                client_ip,
            )
            .await;
        }
        return McpDispatch::Accepted;
    }
    let rpc_id = id.unwrap_or(Value::Null);
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    match method {
        "initialize" => {
            let client_version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let _ = record_agent_audit(
                tx,
                agent,
                "initialize",
                Some("agent_grant"),
                &[agent.grant_id().to_owned()],
                "ok",
                &json!({"protocol_version": client_version}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(
                rpc_id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "setjoin-mcp",
                        "version": "0.1.0"
                    }
                }),
            ))
        }
        "ping" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "ping",
                None,
                &[],
                "ok",
                &json!({}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(rpc_id, json!({})))
        }
        "tools/list" => {
            let tools = foundation_tools(agent);
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/list",
                Some("agent_grant"),
                &[agent.grant_id().to_owned()],
                "ok",
                &json!({"tool_count": tools.len()}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(rpc_id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if tool_name == "agent_who_am_i" {
                let me = agent_me(agent);
                let _ = record_agent_audit(
                    tx,
                    agent,
                    "tools/call",
                    Some("tool"),
                    &[tool_name.to_owned()],
                    "ok",
                    &json!({"tool": tool_name}),
                    client_ip,
                )
                .await;
                let text = serde_json::to_string(&me).unwrap_or_else(|_| "{}".into());
                return McpDispatch::JsonResponse(rpc_ok(
                    rpc_id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                ));
            }
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/call",
                Some("tool"),
                &[tool_name.to_owned()],
                "error",
                &json!({"tool": tool_name, "reason": "tool_not_found"}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_error(rpc_id, -32601, "Unknown MCP tool"))
        }
        other => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mcp.unknown_method",
                None,
                &[other.chars().take(64).collect()],
                "error",
                &json!({"code": -32601}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_error(rpc_id, -32601, "Method not found"))
        }
    }
}

fn foundation_tools(agent: &AgentPrincipal) -> Vec<Value> {
    vec![json!({
        "name": "agent_who_am_i",
        "description": "Inspect the active AgentGrant identity and live intersected scopes.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": true,
            "openWorldHint": false
        },
        "_meta": {
            "activeScopes": agent.scopes().iter().collect::<Vec<_>>()
        }
    })]
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

pub fn format_sse_message(payload: &Value) -> String {
    let encoded = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    format!("event: message\ndata: {encoded}\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sse_envelope_cleanly() {
        let sse = format_sse_message(&json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
        assert!(sse.starts_with("event: message\ndata: "));
        assert!(sse.ends_with("\n\n"));
    }
}
