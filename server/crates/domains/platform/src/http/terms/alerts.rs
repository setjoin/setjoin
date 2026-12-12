//! Group `alerts`: Go's `AlertsHandler` (`/admin/alerts*`). Reads need `audit.read`
//! (`requireLogsPerm`, refused to a domain-scoped principal), writes `security.write`.
//! Every refusal is `httputil.WriteError`, a minimal problem.
use setjoin_http_wire::response::status_problem;
use super::super::Body;
use super::{Action, Env};
use crate::alerts;
use hyper::Request;
use hyper::Response;
use serde_json::Value;
use setjoin_pg::CommandOutcome;

/// `{"checkName": ..}` decoded like Go: case-folded keys, a wrongly typed value fails,
/// `null` keeps what is there, the last string wins.
struct CheckName(String);
impl<'de> serde::Deserialize<'de> for CheckName {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = CheckName;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<CheckName, E> {
                Ok(CheckName(String::new()))
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<CheckName, M::Error> {
                let mut name = String::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "checkName" {
                        if let Some(v) = map.next_value::<Option<String>>()? {
                            name = v;
                        }
                    } else {
                        let _: serde::de::IgnoredAny = map.next_value()?;
                    }
                }
                Ok(CheckName(name))
            }
        }
        decoder.deserialize_any(V)
    }
}

/// Bounded body cap for alert `ack` / `unsuppress` JSON payloads (#243).
const ALERT_ACTION_BODY_CAP: usize = 64 << 10;
/// Bounded body cap for alert config `PUT /admin/alerts/config` JSON payloads (#243).
const ALERT_CONFIG_BODY_CAP: usize = 1 << 20;

async fn check_name(r: &mut Request<Body>) -> Result<String, ()> {
    super::json_body::<CheckName>(r, ALERT_ACTION_BODY_CAP)
        .await
        .map(|c| c.0)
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
            let Ok(value) = super::json_body::<Value>(&mut r, ALERT_CONFIG_BODY_CAP).await else {
                return status_problem(400, "invalid JSON", e.c.scheme, e.id);
            };
            let map = match value {
                Value::Object(map) => map,
                Value::Null => serde_json::Map::new(),
                _ => return status_problem(400, "invalid JSON", e.c.scheme, e.id),
            };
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
            match alerts::set_config(e.factory, e.user, e.admin, &map, e.operation).await {
                CommandOutcome::Committed(()) => e.no_content(),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", e.c.scheme, e.id)
                }
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
    }
}
