//! Real policy documents with independent expectations for each decision path.
use serde_json::{json, Value};
use setjoin_conditional_access::policy::eval::{evaluate, Context, Policy, Snapshot};

#[test]
fn evaluate_and_simulate_match_policy_rules() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../tests/conformance/authzgates/evaluation-cases.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 63);
    let mut names = std::collections::BTreeSet::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        assert!(names.insert(name), "duplicate policy scenario {name}");
        let v = &case["context"];
        let t = |k: &str| v[k].as_str().unwrap_or("").to_owned();
        let ids = |k: &str| {
            v[k].as_array()
                .map_or_else(Vec::new, |a| a.iter().filter_map(Value::as_i64).collect())
        };
        let c = Context {
            user_id: v["user_id"].as_i64().unwrap_or(0),
            group_ids: ids("group_ids"),
            role_group_ids: ids("role_group_ids"),
            is_guest: v["is_guest"] == true,
            source_ip: t("source_ip"),
            country: t("country"),
            auth_method: t("auth_method"),
            protocol: t("protocol"),
            client_type: t("client_type"),
            user_agent: t("user_agent"),
            device_fp: t("device_fp"),
            current_acr: t("current_acr"),
            completed_factors: v["completed_factors"].as_array().map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            }),
            device_bound: v["device_bound"] == true,
            enroll_state: t("enroll_state"),
            risk_level: t("risk_level"),
            trust_tier: t("trust_tier_override"),
            request_time: Some(
                v["request_time"]
                    .as_str()
                    .unwrap()
                    .parse::<jiff::Timestamp>()
                    .unwrap()
                    .as_second(),
            ),
            ..Default::default()
        };
        let s = Snapshot {
            policies: case["policies"]
                .as_array()
                .unwrap()
                .iter()
                .cloned()
                .map(Policy::from_document)
                .collect(),
            locations: case["locations"].as_array().cloned(),
            strengths: case["strengths"].as_array().unwrap().clone(),
            break_glass: case["break_glass"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_i64)
                .collect(),
        };

        check_policy(name, &s, &c);
    }
}

fn check_policy(name: &str, s: &Snapshot, c: &Context) {
    let r = evaluate(s, c);
    let simulated: Value = serde_json::from_str(
        &setjoin_conditional_access::policy::eval::simulate_json(s, c),
    )
    .unwrap();
    let skipped = match name {
        "time-overnight-miss" => Some("time_of_day"),
        "named-198.51.100.5" | "named-bad" => Some("location_in"),
        n => n.strip_suffix("-miss"),
    };
    let out_of_scope = name.strip_suffix("-scope-False");
    let excluded = matches!(name, "break-glass" | "exclude-user" | "exclude-group");
    let mut trace = Vec::new();
    let mut applied = None;
    for Policy(p) in &s.policies {
        let mut entry = json!({"policy_id":p["id"],"name":p["name"],"priority":p["priority"],"scope":p["scope_type"],"outcome":"skipped"});
        if excluded {
            entry["outcome"] = json!("excluded");
        } else if let Some(scope) = out_of_scope {
            entry["first_failed"] = json!(format!("scope:{scope}"));
        } else if let Some(condition) = skipped {
            entry["first_failed"] = json!(condition);
        } else if p["state"] == "report_only" {
            entry["outcome"] = json!("would_block");
        } else {
            assert!(applied.is_none());
            entry["outcome"] = json!("applied");
            applied = Some(p);
        }
        trace.push(entry);
    }
    assert_eq!(r.evaluated, trace, "trace {name}");
    let mut simulation = json!({"matched_policy":null,"decision":"applied","evaluated":trace});
    assert_eq!(r.report_only, name == "report-only", "{name}");
    assert_eq!(
        r.would_decision,
        if name == "report-only" { "block" } else { "" },
        "{name}"
    );
    if let Some(policy) = applied {
        assert_eq!(r.policy_id, 1, "{name}");
        let (decision, reason) = decision(name);
        assert_eq!(r.decision, decision, "{name}");
        assert_eq!(r.reason, reason, "{name}");
        simulation["matched_policy"] = json!(1);
        simulation["decision"] = json!(decision);
        let grants = simulation_grants(name, &policy["actions"]);
        if !grants.is_empty() {
            simulation["grants"] = json!(grants);
        }
    } else {
        assert_eq!(r.policy_id, 0, "{name}");
        assert_eq!(r.decision, "allow", "{name}");
        assert_eq!(r.reason, "no matching policy (default allow)", "{name}");
    }
    assert_eq!(r.limited_web, name == "one-limited_web", "{name}");
    let (remediation, terms) = match name {
        "terms" => ("terms", 12),
        "risk-medium" | "risk-high" => ("risk", 0),
        _ => ("", 0),
    };
    assert_eq!(
        (r.remediation.as_str(), r.terms_id),
        (remediation, terms),
        "{name}"
    );
    assert_eq!(simulated, simulation, "simulation {name}");
}

fn simulation_grants(name: &str, action: &Value) -> Vec<Value> {
    match name {
        "empty-grants" | "grant-non-object" | "compliant-False" | "compliant-True" => vec![],
        "grant-dual-mismatch" => vec![json!({"type":""})],
        n if n.starts_with("acr-") => {
            vec![json!({"type":"require_acr","acr":action["grants"][0]["acr"]})]
        }
        n if n.starts_with("all-") || n.starts_with("one-") => vec![
            json!({"type":"block"}),
            json!({"type":n.split_once('-').unwrap().1}),
        ],
        _ => vec![json!({"type":action["action"]})],
    }
}

fn decision(name: &str) -> (&'static str, &'static str) {
    const BLOCKED: &str = "policy \"p\" blocked (grant type=\"block\")";
    const ALL: &str = "policy \"p\" matched (operator=all)";
    match name {
        "terms" => ("block", "terms of use acceptance required"),
        "risk-medium" | "risk-high" => ("block", "risk remediation required (re-authenticate)"),
        "risk-none" => ("allow", "require_risk_remediation: user risk not elevated"),
        "compliant-False" => ("block", "device not enrolled/approved under lockdown"),
        "compliant-True" => ("allow", "compliant device (bound + approved)"),
        "empty-grants" | "grant-non-object" => {
            ("block", "policy \"p\" blocked (empty grants — fail-closed)")
        }
        "grant-dual-mismatch" => ("block", "policy \"p\" blocked (grant type=\"\")"),
        "allow" | "acr-aal1-aal2" | "acr-aal2-aal2" | "acr-custom-custom" => ("allow", ALL),
        "acr-aal2-aal1" | "acr-custom-aal2" => ("step_up", ALL),
        "one-allow" => (
            "allow",
            "policy \"p\" matched (operator=one, grant \"allow\" satisfied)",
        ),
        "one-limited_web" => (
            "allow",
            "policy \"p\" matched (operator=one, grant \"limited_web\" satisfied)",
        ),
        "one-notify" | "one-step_up" | "one-bogus" => {
            ("block", "policy \"p\" matched (operator=one)")
        }
        "block"
        | "first-on-after-report"
        | "named-192.0.2.5"
        | "time-utc"
        | "time-shanghai"
        | "time-unknown-zone" => ("block", BLOCKED),
        n if n.ends_with("-match") || n.ends_with("-scope-True") || n.starts_with("all-") => {
            ("block", BLOCKED)
        }
        other => panic!("scenario needs an independent decision expectation: {other}"),
    }
}
