//! Health checks are visible to organization-wide audit readers. Mutations
//! require security.write and accept one bounded JSON document.
use super::super::Body;
use super::{Action, Env};
use crate::alerts;
use hyper::Request;
use hyper::Response;
use serde_json::Value;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CheckName {
    #[serde(default)]
    check_name: String,
}

/// PostgreSQL text and JSONB cannot represent a zero byte. Check decoded strings
/// so a quoted backslash followed by the characters u0000 stays valid.
fn has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(has_nul),
        Value::Object(m) => m.iter().any(|(k, v)| k.contains('\0') || has_nul(v)),
        _ => false,
    }
}

/// Bounded body cap for alert `ack` / `unsuppress` JSON payloads (#243).
const ALERT_ACTION_BODY_CAP: usize = 64 << 10;
/// Bounded body cap for alert config `PUT /admin/alerts/config` JSON payloads (#243).
const ALERT_CONFIG_BODY_CAP: usize = 1 << 20;

async fn check_name(r: &mut Request<Body>) -> Result<String, ()> {
    super::json_body::<CheckName>(r, ALERT_ACTION_BODY_CAP)
        .await
        .map(|v| v.check_name)
        .and_then(|name| {
            if name.contains('\0') {
                Err(())
            } else {
                Ok(name)
            }
        })
}

pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    match what {
        Action::AlertList => match alerts::list(e.factory, e.admin).await {
            Ok(body) => e.reply(body, 200),
            Err(_) => status_problem(500, "database error", e.c.scheme, e.id),
        },
        Action::AlertConfigGet => match alerts::config(e.factory, e.admin).await {
            Ok(body) => e.reply(body, 200),
            Err(_) => status_problem(500, "database error", e.c.scheme, e.id),
        },
        Action::AlertAck | Action::AlertUnsuppress => {
            let Ok(name) = check_name(&mut r).await else {
                return status_problem(400, "invalid JSON", e.c.scheme, e.id);
            };
            if name.is_empty() {
                return status_problem(400, "checkName required", e.c.scheme, e.id);
            }
            let outcome = if what == Action::AlertAck {
                alerts::acknowledge(e.factory, e.user, e.admin, &name, e.operation).await
            } else {
                alerts::unsuppress(e.factory, e.user, e.admin, &name, e.operation).await
            };
            match outcome {
                CommandOutcome::Committed(()) => e.no_content(),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", e.c.scheme, e.id)
                }
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
        _ => {
            // Validate structure while retaining the exact JSON numbers for JSONB.
            let Ok(document) = setjoin_http_wire::input::read_json_body::<
                Box<serde_json::value::RawValue>,
            >(&mut r, ALERT_CONFIG_BODY_CAP)
            .await
            else {
                return status_problem(400, "invalid JSON", e.c.scheme, e.id);
            };
            let Ok(Value::Object(map)) = serde_json::from_str(document.get()) else {
                return status_problem(400, "invalid JSON", e.c.scheme, e.id);
            };
            if map
                .iter()
                .any(|(key, value)| key.contains('\0') || has_nul(value))
            {
                return status_problem(400, "invalid JSON", e.c.scheme, e.id);
            }
            if let Some(key) = map
                .keys()
                .find(|k| !k.starts_with("hc_") && !k.starts_with("alert_"))
            {
                return status_problem(
                    400,
                    &format!("config key not writable via alerts API: {key}"),
                    e.c.scheme,
                    e.id,
                );
            }
            match alerts::set_config(e.factory, e.user, e.admin, document.get(), e.operation).await
            {
                CommandOutcome::Committed(()) => e.no_content(),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", e.c.scheme, e.id)
                }
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
    }
}
