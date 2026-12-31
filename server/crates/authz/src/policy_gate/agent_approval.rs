//! Re-evaluate an admitted HTTP confirmation using the claim transaction's locked facts.
use super::{
    is_uuid_syntax, sha256_hex, AuthKind, GateAdmission, GateRequest, PolicyContext,
    ProtocolSurface,
};
use crate::policy::{
    self,
    eval::{evaluate, risk_score, Policy, Snapshot},
};
use serde_json::{json, Value};
use setjoin_contracts::json::parse_json;

pub(super) struct AgentApproval {
    pub(super) action_id: String,
    pub(super) request: PolicyContext,
    pub(super) proven_device: Option<i64>,
    pub(super) device_trust_checked: bool,
}

/// The issuer uses "otp" for both TOTP and backup codes. Neither "otp"
/// nor a generic MFA marker identifies a completed TOTP factor.
pub(super) fn completed_factors(amr: Option<&Value>) -> Option<Vec<String>> {
    let Some(methods) = amr else {
        return Some(Vec::new());
    };
    let methods = methods.as_array()?;
    let mut factors = Vec::new();
    for method in methods {
        let factor = match method.as_str()? {
            "pwd" => "password",
            "hwk" => "webauthn",
            "swk" if methods.iter().any(|m| m == "user") => "push",
            name @ ("password" | "webauthn" | "totp" | "push") => name,
            _ => continue,
        };
        factors.push(factor.to_owned());
    }
    Some(factors)
}

pub(super) fn confirmation_id<'a>(
    req: &GateRequest<'a>,
    kind: AuthKind,
    guest: bool,
) -> Option<&'a str> {
    if req.surface != ProtocolSurface::Http
        || req.method != "POST"
        || kind != AuthKind::JwtBearer
        || guest
    {
        return None;
    }
    let path = req.path.split('?').next()?;
    let id = path
        .strip_prefix("/api")
        .unwrap_or(path)
        .strip_prefix("/v1/agent/confirm/")?;
    is_uuid_syntax(id).then_some(id)
}

impl GateAdmission {
    /// Only hashes and the numeric ID from the verified device proof cross into SQL.
    pub fn agent_execution_context(&self, grant_id: &str) -> String {
        let Some(approval) = &self.agent_approval else {
            return "null".into();
        };
        let hash = |value: &str| {
            if value.is_empty() {
                String::new()
            } else {
                sha256_hex(value.as_bytes())
            }
        };
        json!({
            "grant_id": grant_id,
            "device_id": approval.proven_device,
            "device_hash": hash(&approval.request.device_fp),
            "country": approval.request.country,
            "session_device_hash": hash(&self.device_id),
        })
        .to_string()
    }

    /// Pass the same context and unmodified snapshot to the claim on this transaction.
    pub fn agent_execution_allowed(&self, action_id: &str, grant_id: &str, snapshot: &str) -> bool {
        let Some(approval) = &self.agent_approval else {
            return false;
        };
        let Ok(facts) = parse_json::<Value>(snapshot.as_bytes()) else {
            return false;
        };
        approval.action_id.eq_ignore_ascii_case(action_id)
            && is_uuid_syntax(grant_id)
            && facts["actor_id"].as_i64() == Some(self.user_id())
            && facts["action_id"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(action_id))
            && facts["grant_id"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(grant_id))
            && approval.evaluate(&facts) == Some(true)
    }
}

impl AgentApproval {
    fn evaluate(&self, facts: &Value) -> Option<bool> {
        let enforce_trust = facts["device_trust_enforcement"].as_bool()?;
        let revoked = facts["session_revoked"].as_bool()?;
        if enforce_trust && (!self.device_trust_checked || revoked) {
            return Some(false);
        }
        let enabled = facts["conditional_access"].as_bool()?;
        let lockdown = facts["device_lockdown"].as_bool()?;
        let bound = facts["device_bound"].as_bool()?;
        let enrollment = facts["enroll_state"].as_str()?;
        let trust = facts["trust_tier"].as_str()?;
        let geo = facts["geo_tier"].as_str()?;
        let minute = facts["minute"].as_i64()?;
        let time = minute.checked_mul(60)?;
        jiff::Timestamp::from_second(time).ok()?;
        if !matches!(geo, "low" | "medium" | "high" | "critical")
            || !matches!(trust, "known" | "managed" | "unknown")
            || !matches!(
                enrollment,
                "" | "unenrolled" | "enrolled" | "approved" | "revoked"
            )
            || (bound && (self.proven_device.is_none() || matches!(enrollment, "" | "revoked")))
            || minute < 0
        {
            return None;
        }
        let groups = ids(&facts["groups"])?;
        let roles = ids(&facts["roles"])?;
        let unmet_terms = ids(&facts["unmet_terms"])?;
        let risk_enabled = facts["user_risk_enabled"].as_bool()?;
        let live_risk = facts["risk_level"].as_str()?;
        if (risk_enabled && !enabled) || (!risk_enabled && live_risk != "none") {
            return None;
        }
        let emergency_enabled = facts["break_glass_active"].as_bool()?;
        let emergency_actor = facts["break_glass_actor"].as_bool()?;
        if emergency_actor && !emergency_enabled {
            return None;
        }
        let policies = facts["policies"].as_array()?;
        let locations = facts["locations"].as_array()?;
        let strengths = facts["strengths"].as_array()?;
        if !enabled || emergency_actor {
            return Some(true);
        }
        if lockdown && emergency_enabled && !(bound && enrollment == "approved") {
            return Some(false);
        }
        if !locations.iter().all(valid_location) || !strengths.iter().all(valid_strength) {
            return None;
        }
        let snapshot = Snapshot {
            policies: policies
                .iter()
                .map(|p| policy_row(p, minute))
                .collect::<Option<_>>()?,
            locations: Some(locations.clone()),
            strengths: strengths.clone(),
            break_glass: Vec::new(),
        };
        let ctx = PolicyContext {
            group_ids: groups,
            role_group_ids: roles,
            risk_level: risk_floor(&self.request.risk_level, live_risk)?.into(),
            device_bound: bound,
            enroll_state: enrollment.into(),
            trust_tier: trust.into(),
            geo_tier: geo.into(),
            score_band: risk_score(geo, self.request.feed_hits, self.request.vpn_score)
                .1
                .into(),
            request_time: Some(time),
            ..self.request.clone()
        };
        let result = evaluate(&snapshot, &ctx);
        Some(match result.decision.as_str() {
            "allow" | "notify" => true,
            "block" if result.remediation == "terms" => {
                result.terms_id > 0 && !unmet_terms.contains(&result.terms_id)
            }
            _ => false,
        })
    }
}

// A later risk finding can require remediation. It cannot clear a requirement
// established by the signed evidence on the request.
fn risk_floor<'a>(signed: &'a str, current: &'a str) -> Option<&'a str> {
    let rank = |level: &str| match level {
        "none" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        _ => None,
    };
    let signed = if signed.is_empty() { "none" } else { signed };
    Some(if rank(current)? > rank(signed)? {
        current
    } else {
        signed
    })
}

fn ids(value: &Value) -> Option<Vec<i64>> {
    value.as_array()?.iter().map(Value::as_i64).collect()
}

fn policy_row(row: &Value, minute: i64) -> Option<Policy> {
    let target = row["scope_target"].as_str()?;
    let valid_scope = match row["scope_type"].as_str()? {
        "global" => true,
        "guests" => target.is_empty(),
        "group" | "role" | "user" => target.parse::<i64>().is_ok_and(|id| id > 0),
        _ => false,
    };
    let conditions = row["conditions"].as_object()?;
    let actions = row["actions"].as_object()?;
    if !valid_scope
        || row["id"].as_i64()? <= 0
        || !matches!(row["state"].as_str()?, "on" | "report_only")
        || (minute == 0 && conditions.contains_key("time_of_day"))
    {
        return None;
    }
    row["priority"].as_i64()?;
    ids(&row["exclude_groups"])?;
    ids(&row["exclude_users"])?;
    policy::validate_document(Some(conditions), Some(actions)).ok()?;
    Some(Policy::from_document(row.clone()))
}

fn valid_location(row: &Value) -> bool {
    row["id"].as_i64().is_some_and(|id| id > 0)
        && row["is_trusted"].is_boolean()
        && row["countries"]
            .as_array()
            .is_some_and(|values| values.iter().all(Value::is_string))
        && row["ip_ranges"].as_array().is_some_and(|values| {
            values.iter().all(|v| {
                v.as_str()
                    .is_some_and(|s| s.parse::<ipnet::IpNet>().is_ok())
            })
        })
}

fn valid_strength(row: &Value) -> bool {
    row["id"].as_i64().is_some_and(|id| id > 0)
        && matches!(row["min_acr"].as_str(), Some("aal1" | "aal2" | "aal3"))
        && row["requirement"].as_array().is_some_and(|combos| {
            combos.iter().all(|combo| {
                combo.as_array().is_some_and(|factors| {
                    !factors.is_empty()
                        && factors
                            .iter()
                            .all(|f| f.as_str().is_some_and(|s| !s.is_empty()))
                })
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::{ActorId, Generation};
    use std::sync::Arc;

    const ACTION: &str = "01234567-0123-4567-89ab-0123456789ab";
    const GRANT: &str = "12345678-0123-4567-89ab-0123456789ab";

    fn admission(device: Option<i64>, acr: &str, amr: &[&str]) -> GateAdmission {
        let request = PolicyContext {
            user_id: 72,
            protocol: "http".into(),
            source_ip: "192.0.2.24".into(),
            country: "CA".into(),
            user_agent: "Linux".into(),
            auth_method: "passkey".into(),
            current_acr: acr.into(),
            client_type: policy::http_client_type("Linux").into(),
            completed_factors: completed_factors(Some(&json!(amr))),
            device_fp: "hello".into(),
            risk_level: "medium".into(),
            ..Default::default()
        };
        GateAdmission {
            surface: ProtocolSurface::Http,
            auth_kind: AuthKind::JwtBearer,
            actor: ActorId::new(72).unwrap(),
            email: "test@example.test".into(),
            is_guest: false,
            primary_mailbox: None,
            mailbox_blocked: false,
            issued_at: 1,
            expires_at: Some(1_900_000_000),
            token_id: "opaque-session".into(),
            token_family: "opaque-family".into(),
            device_id: "abc".into(),
            impersonator: None,
            limited_web: false,
            entitlements: Default::default(),
            agent: None,
            audit_meta: AuditMeta::new("test@example.test", "192.0.2.24"),
            generation: Generation(1),
            domain_scope: None,
            signed_admin: false,
            permissions: vec![],
            acr: acr.into(),
            amr: amr.iter().map(|s| s.to_string()).collect(),
            agent_approval: Some(Arc::new(AgentApproval {
                action_id: ACTION.into(),
                request,
                proven_device: device,
                device_trust_checked: true,
            })),
        }
    }

    fn facts(actions: Value) -> Value {
        json!({
            "actor_id":72, "action_id":ACTION, "grant_id":GRANT, "conditional_access":true,
            "device_lockdown":false, "device_trust_enforcement":false,
            "session_revoked":false, "device_bound":false, "enroll_state":"",
            "user_risk_enabled":false, "risk_level":"none",
            "trust_tier":"unknown", "geo_tier":"low", "minute":0,
            "break_glass_actor":false, "break_glass_active":false, "locations":[], "strengths":[], "groups":[], "roles":[],
            "unmet_terms":[], "policies":[{
                "id":1,"priority":1,"name":"Approval", "scope_type":"global","scope_target":"",
                "conditions":{}, "actions":actions, "state":"on", "exclude_users":[], "exclude_groups":[]
            }]
        })
    }

    fn allowed(gate: &GateAdmission, snapshot: &Value) -> bool {
        gate.agent_execution_allowed(ACTION, GRANT, &snapshot.to_string())
    }

    #[test]
    fn execution_context_keeps_proof_id_separate_from_session_device() {
        let mut gate = admission(Some(91), "aal1", &[]);
        let context: Value = parse_json(gate.agent_execution_context(GRANT).as_bytes()).unwrap();
        assert_eq!(
            context,
            json!({
                "grant_id":GRANT, "device_id":91, "country":"CA",
                "device_hash":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
                "session_device_hash":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            })
        );
        let debug = format!("{gate:?}");
        for private in [
            "abc",
            "hello",
            "opaque-session",
            "opaque-family",
            "passkey",
            ACTION,
        ] {
            assert!(!debug.contains(private));
        }
        let allow = facts(json!({"action":"allow"}));
        assert!(allowed(&gate, &allow));
        gate.agent_approval = None;
        assert_eq!(gate.agent_execution_context(GRANT), "null");
        assert!(!allowed(&gate, &allow));
    }

    #[test]
    fn only_a_complete_matching_snapshot_can_authorize_execution() {
        let gate = admission(None, "", &[]);
        let allow = facts(json!({"action":"notify"}));
        assert!(allowed(&gate, &allow));
        assert!(!gate.agent_execution_allowed(ACTION, GRANT, "{"));
        assert!(!gate.agent_execution_allowed(GRANT, GRANT, &allow.to_string()));
        for (key, value) in [
            ("actor_id", json!(71)),
            ("grant_id", json!(ACTION)),
            ("action_id", json!(GRANT)),
            ("conditional_access", json!("false")),
            ("groups", json!([null])),
            ("roles", json!({})),
            ("policies", json!([{}])),
            ("strengths", json!([{}])),
            ("locations", json!([{}])),
            ("geo_tier", json!("other")),
            ("trust_tier", json!("other")),
            ("minute", json!(i64::MAX)),
            ("device_bound", json!(true)),
            ("break_glass_active", Value::Null),
            ("break_glass_actor", json!(true)),
            ("user_risk_enabled", Value::Null),
            ("risk_level", json!("high")),
        ] {
            let mut invalid = allow.clone();
            invalid[key] = value;
            assert!(!allowed(&gate, &invalid), "{key}");
        }
        let mut wrong = allow;
        wrong["policies"][0]["conditions"] = json!({"unknown_condition":false});
        assert!(!allowed(&gate, &wrong));
        wrong["policies"][0]["conditions"] = json!({});
        wrong["policies"][0]["actions"] = json!({"action":"unknown"});
        assert!(!allowed(&gate, &wrong));
    }

    #[test]
    fn current_memberships_order_terms_and_report_only_control_execution() {
        let gate = admission(None, "aal1", &[]);
        let mut live = facts(json!({"action":"block"}));
        live["policies"][0]["scope_type"] = json!("role");
        live["policies"][0]["scope_target"] = json!("8");
        live["policies"][0]["conditions"] = json!({"user_group":7, "auth_method":"passkey"});
        live["groups"] = json!([7]);
        assert!(allowed(&gate, &live));
        live["roles"] = json!([8]);
        assert!(!allowed(&gate, &live));
        live["policies"][0]["state"] = json!("report_only");
        assert!(allowed(&gate, &live));
        live["policies"][0]["state"] = json!("on");
        live["policies"][0]["exclude_groups"] = json!([7]);
        assert!(allowed(&gate, &live));
        live["policies"][0]["exclude_groups"] = json!([]);
        let mut first = facts(json!({"action":"require_terms", "tou_id":3}))["policies"][0].clone();
        first["id"] = json!(2);
        first["priority"] = json!(0);
        live["policies"].as_array_mut().unwrap().insert(0, first);
        assert!(allowed(&gate, &live));
        live["unmet_terms"] = json!([3]);
        assert!(!allowed(&gate, &live));
        live["conditional_access"] = json!(false);
        assert!(allowed(&gate, &live));
    }

    #[test]
    fn risk_recheck_can_raise_but_never_lower_a_signed_requirement() {
        assert_eq!(risk_floor("high", "none"), Some("high"));
        assert_eq!(risk_floor("medium", "low"), Some("medium"));
        assert_eq!(risk_floor("low", "high"), Some("high"));
        assert_eq!(risk_floor("", "none"), Some("none"));
        assert_eq!(risk_floor("unknown", "none"), None);
        let mut live = facts(json!({"action":"require_risk_remediation"}));
        let mut gate = admission(None, "aal2", &[]);
        assert!(!allowed(&gate, &live));
        Arc::get_mut(gate.agent_approval.as_mut().unwrap())
            .unwrap()
            .request
            .risk_level
            .clear();
        assert!(allowed(&gate, &live));
        live["user_risk_enabled"] = json!(true);
        for (level, expected) in [
            ("low", true),
            ("medium", false),
            ("high", false),
            ("bad", false),
        ] {
            live["risk_level"] = json!(level);
            assert_eq!(allowed(&gate, &live), expected);
        }
    }

    #[test]
    fn issuer_evidence_matches_only_completed_factors() {
        assert_eq!(completed_factors(None), Some(vec![]));
        for bad in [Value::Null, json!("pwd"), json!(["pwd", 1])] {
            assert!(completed_factors(Some(&bad)).is_none());
        }
        let mut live = facts(json!({"grants":[{"type":"require_strength","strength_id":3}]}));
        live["strengths"] = json!([{"id":3, "min_acr":"aal2",
            "requirement":[["password","totp"],["password","push"],["webauthn"]]}]);
        for amr in [
            &["mfa", "otp", "pwd"][..],
            &["pwd", "swk"],
            &["pwd", "user"],
        ] {
            assert!(!allowed(&admission(None, "aal2", amr), &live));
        }
        for amr in [
            &["mfa", "pwd", "swk", "user"][..],
            &["pwd", "totp"],
            &["hwk"],
        ] {
            assert!(allowed(&admission(None, "aal2", amr), &live));
            assert!(!allowed(&admission(None, "aal1", amr), &live));
        }
    }

    #[test]
    fn live_location_risk_and_strength_use_admitted_evidence() {
        let strong = admission(None, "aal2", &["webauthn"]);
        let mut live = facts(json!({"action":"require_risk_remediation"}));
        live["policies"][0]["conditions"] = json!({
            "device_trust":"known", "ip_reputation":"medium", "geo_risk_tier":"high",
            "location_trusted":true, "device_platform":"linux", "country_in":["CA"],
            "time_of_day":{"start":"00:00","end":"00:02","tz":"UTC"}
        });
        live["minute"] = json!(1441);
        live["geo_tier"] = json!("high");
        live["trust_tier"] = json!("known");
        assert!(allowed(&strong, &live));
        live["locations"] =
            json!([{"id":5,"ip_ranges":["192.0.2.0/24"], "countries":[], "is_trusted":true}]);
        assert!(!allowed(&strong, &live));
        live["minute"] = json!(1442);
        assert!(allowed(&strong, &live));
        let mut strength = facts(json!({"grants":[{"type":"require_strength","strength_id":9}]}));
        strength["strengths"] = json!([{"id":9,"min_acr":"aal2","requirement":[["webauthn"]]}]);
        assert!(!allowed(&admission(None, "aal1", &["webauthn"]), &strength));
        assert!(!allowed(&admission(None, "aal2", &["password"]), &strength));
        assert!(allowed(&strong, &strength));
        strength["strengths"][0]["requirement"] = json!([[]]);
        assert!(!allowed(&strong, &strength));
    }

    #[test]
    fn lockdown_requires_live_approval_and_break_glass_cannot_bypass_trust() {
        let gate = admission(Some(91), "aal2", &[]);
        let mut live = facts(json!({"action":"allow"}));
        live["device_lockdown"] = json!(true);
        assert!(allowed(&gate, &live));
        live["break_glass_active"] = json!(true);
        assert!(!allowed(&gate, &live));
        live["device_bound"] = json!(true);
        live["enroll_state"] = json!("approved");
        assert!(allowed(&gate, &live));
        assert!(!allowed(&admission(None, "aal2", &[]), &live));
        live["enroll_state"] = json!("enrolled");
        assert!(!allowed(&gate, &live));
        live["device_bound"] = json!(false);
        live["enroll_state"] = json!("revoked");
        assert!(!allowed(&gate, &live));
        live["break_glass_actor"] = json!(true);
        live["policies"][0]["actions"] = json!({"action":"block"});
        assert!(allowed(&gate, &live));
        live["device_trust_enforcement"] = json!(true);
        assert!(allowed(&gate, &live));
        let mut unchecked = admission(Some(91), "aal2", &[]);
        Arc::get_mut(unchecked.agent_approval.as_mut().unwrap())
            .unwrap()
            .device_trust_checked = false;
        assert!(!allowed(&unchecked, &live));
        live["session_revoked"] = json!(true);
        assert!(!allowed(&gate, &live));
        live["conditional_access"] = json!(false);
        assert!(!allowed(&gate, &live));
    }
}
