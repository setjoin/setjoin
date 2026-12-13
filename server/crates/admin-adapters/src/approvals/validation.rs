//! Validate wire types before PostgreSQL converts the body to jsonb. In
//! particular, jsonb conversion can normalize exponent notation to an integer.
use hyper::Request;
use serde_json::{Map, Value};
use setjoin_http_wire::input::read_json_object;

use crate::Body;

fn positive_id(v: &Value) -> bool {
    v.as_i64().is_some_and(|n| n > 0)
}

fn nonblank(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| !s.trim().is_empty() && !s.contains('\0'))
}

fn conditions(fields: &Map<String, Value>, consumer: Option<&str>) -> bool {
    // For a patch, the reducer binds the allowed subset to the locked target.
    let allows = |kind| consumer.is_none_or(|c| c == kind);
    fields.iter().all(|(name, value)| match name.as_str() {
        "external" => allows("mail.external_send") && value.is_boolean(),
        "recipient_domain" => allows("mail.external_send") && nonblank(value),
        "invited_domain" => allows("guest.invite") && nonblank(value),
        "host_domain_id" => allows("guest.invite") && positive_id(value),
        "classification" => {
            (allows("drive.export") || allows("drive.share"))
                && matches!(value.as_str(), Some("regular" | "secure" | "gxp"))
        }
        "space_id" => (allows("drive.export") || allows("drive.share")) && positive_id(value),
        "action" => allows("drive.export") && matches!(value.as_str(), Some("download" | "print")),
        _ => false,
    })
}

fn approver(fields: &Map<String, Value>, fallback: bool, drive: bool) -> bool {
    match fields.get("kind").and_then(Value::as_str) {
        Some("default_admin") => fields.len() == 1,
        Some("named") => fields.len() == 2 && fields.get("user_id").is_some_and(positive_id),
        Some("role_group") if !fallback => {
            fields.len() == 2 && fields.get("role_group_id").is_some_and(positive_id)
        }
        Some("manager") if !fallback => {
            fields.len() == 1
                || (fields.len() == 2
                    && fields
                        .get("fallback")
                        .and_then(Value::as_array)
                        .is_some_and(|steps| {
                            steps
                                .iter()
                                .all(|s| s.as_object().is_some_and(|f| approver(f, true, drive)))
                        }))
        }
        Some("skip") => fallback && !drive && fields.len() == 1,
        _ => false,
    }
}

async fn policy(r: &mut Request<Body>, create: bool) -> Result<String, &'static str> {
    let fields = read_json_object::<Map<String, Value>>(r, 1 << 20)
        .await
        .map_err(|_| "invalid JSON")?;
    if fields.is_empty()
        || fields.iter().any(|(k, v)| match k.as_str() {
            "name" => !v.is_string(),
            "consumerType" => !create || !v.is_string(),
            "enabled" | "requiresApproval" => !v.is_boolean(),
            "conditions" | "approverSpec" => false,
            _ => true,
        })
    {
        return Err("invalid JSON");
    }
    let consumer = fields.get("consumerType").and_then(Value::as_str);
    if create && !consumer.is_some_and(setjoin_approvals::valid_consumer) {
        return Err("invalid consumerType");
    }
    if (create || fields.contains_key("name")) && !fields.get("name").is_some_and(nonblank) {
        return Err("name is required");
    }
    if create || fields.contains_key("conditions") {
        let cond = fields
            .get("conditions")
            .and_then(Value::as_object)
            .ok_or("conditions must be a JSON object")?;
        if !conditions(cond, consumer) {
            return Err("invalid JSON");
        }
    }
    if create || fields.contains_key("approverSpec") {
        let spec = fields
            .get("approverSpec")
            .and_then(Value::as_object)
            .ok_or("approverSpec must be a JSON object")?;
        if !approver(
            spec,
            false,
            matches!(consumer, Some("drive.share" | "drive.export")),
        ) {
            return Err("invalid JSON");
        }
    }
    serde_json::to_string(&fields).map_err(|_| "invalid JSON")
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Reorder {
    consumer_type: String,
    ordered_ids: Vec<i64>,
}

async fn reorder(r: &mut Request<Body>) -> Result<String, &'static str> {
    let body = read_json_object::<Reorder>(r, 1 << 20)
        .await
        .map_err(|_| "invalid JSON")?;
    if !setjoin_approvals::valid_consumer(&body.consumer_type) {
        return Err("invalid consumerType");
    }
    let mut ids = std::collections::HashSet::new();
    if body.ordered_ids.is_empty()
        || body
            .ordered_ids
            .iter()
            .any(|&id| id <= 0 || !ids.insert(id))
    {
        return Err("invalid JSON");
    }
    serde_json::to_string(&body).map_err(|_| "invalid JSON")
}

fn present<'de, T: serde::Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Decision {
    pub decision: String,
    #[serde(default, deserialize_with = "present")]
    pub comment: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub capabilities: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    pub propagation: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub expires_at: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub max_uses: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    pub expected_epoch: Option<String>,
}

impl Decision {
    pub fn drive_fields(&self) -> bool {
        self.capabilities.is_some()
            || self.propagation.is_some()
            || self.expires_at.is_some()
            || self.max_uses.is_some()
            || self.expected_epoch.is_some()
    }

    pub fn drive(&self) -> Option<setjoin_approvals::DriveDecision<'_>> {
        let expected_epoch = match self.expected_epoch.as_deref() {
            Some(s) => {
                let n = s.parse::<i64>().ok()?;
                if n < 0 || n.to_string() != s {
                    return None;
                }
                Some(n)
            }
            None if self.decision == "approve" => return None,
            None => None,
        };
        if self
            .expires_at
            .as_ref()
            .is_some_and(|s| setjoin_contracts::rfc3339::parse_strict(s).is_none())
            || self
                .max_uses
                .is_some_and(|n| n <= 0 || n > i64::from(i32::MAX))
            || self.propagation.as_ref().is_some_and(|s| s.contains('\0'))
            || self.capabilities.as_ref().is_some_and(|caps| {
                caps.is_empty() || caps.iter().any(|s| s.trim().is_empty() || s.contains('\0'))
            })
        {
            return None;
        }
        Some(setjoin_approvals::DriveDecision {
            capabilities: self.capabilities.as_deref(),
            propagation: self.propagation.as_deref(),
            expires_at: self.expires_at.as_deref(),
            max_uses: self.max_uses,
            expected_epoch,
        })
    }
}

pub(super) async fn change(
    r: &mut Request<Body>,
) -> Result<setjoin_approvals::PolicyChange, &'static str> {
    use setjoin_approvals::PolicyChange;
    if r.uri().path() == "/api/admin/approval-policies/reorder" {
        return reorder(r).await.map(PolicyChange::Reorder);
    }
    if let Some(target) = super::policy_target(r.uri().path()) {
        let id = super::parse_id(target).ok_or("invalid policy id")?;
        if r.method() == hyper::Method::DELETE {
            setjoin_http_wire::input::read_body(r, 0)
                .await
                .map_err(|_| "unexpected body")?;
            return Ok(PolicyChange::Delete(id));
        }
        return policy(r, false)
            .await
            .map(|body| PolicyChange::Update(id, body));
    }
    policy(r, true).await.map(PolicyChange::Create)
}
