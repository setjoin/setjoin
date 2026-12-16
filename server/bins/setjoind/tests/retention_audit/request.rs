//! Native HTTP inputs, including the original malformed requests.
use super::*;

pub(super) struct Input {
    pub(super) method: &'static str,
    pub(super) path: String,
    pub(super) body: String,
}

pub(crate) const ROUTES: &[crate::compliance_routes::Registration] = &[
    ("purge", "POST", "/admin/content-search/delete"),
    ("search", "POST", "/admin/content-search/search"),
    ("audit_verify", "GET", "/admin/audit/verify"),
    ("audit_csv", "GET", "/admin/audit/csv"),
    ("audit_list", "GET", "/admin/audit"),
    ("audit_policy", "GET", "/admin/audit/policy"),
    ("audit_set", "PUT", "/admin/audit/policy"),
    ("log_get", "GET", "/admin/retention/logs"),
    ("log_set", "PUT", "/admin/retention/logs"),
    ("log_prune", "POST", "/admin/retention/prune"),
    ("policies", "GET", "/admin/retention/policies"),
    ("create", "POST", "/admin/retention/policies"),
    ("update", "PUT", "/admin/retention/policies/{id}"),
    ("delete", "DELETE", "/admin/retention/policies/{id}"),
];

pub(super) fn route(action: &str) -> (&'static str, &'static str) {
    crate::compliance_routes::endpoint(ROUTES, action)
}

pub(super) fn input(
    action: &str,
    label: &str,
    a: &fixture::Account,
    other: &fixture::Account,
) -> Input {
    let (method, path) = route(action);
    let mut external = path.replace("{id}", if label == "invalid" { "bad" } else { "960002" });
    if label == "bad-query" || (label == "invalid" && matches!(action, "log_get" | "log_prune")) {
        external += "?limit=-1&offset=wat";
    }
    let mut body = match action {
        "search" => r#"{"keywords":"oracle"}"#,
        "audit_set" => r#"{"level":"full","reasonRequiredAreas":["roles","audit"],"reason":"Policy <change>"}"#,
        "log_set" => r#"{"messageTraceDays":7,"mailboxAuditLogDays":null,"authEventDays":-4,"webhookDeliveryDays":30}"#,
        "update" => r#"{"name":"Renamed <policy>","description":"","retainDays":60,"action":"archive","isDefault":true}"#,
        "create" => r#"{"name":"New <policy>","description":"Evidence","retainDays":14}"#,
        _ => "",
    }.to_owned();
    if action == "audit_list" {
        external += match label {
            "invalid" => "?user_id=wat",
            "invalid-utf8" => "?q=%ff",
            "all" => "",
            "filter" => "?target_type=message&q=formula",
            "empty" => "?action=missing",
            "pagination" => "?limit=1&offset=1",
            _ => "?action=compl2.seed",
        };
    }
    if action == "audit_csv" && matches!(label, "invalid" | "ignored-filter") {
        external += "?action=missing&user_id=wat&limit=-1";
    }
    if action == "audit_verify" {
        external += match label {
            "invalid" => "?from_id=wat&to_id=nope",
            "range" => "?from_id=2&to_id=2",
            "empty" => "?from_id=99999999",
            _ => "",
        };
    }
    if action == "audit_policy" && label == "invalid" {
        external += "?level=unknown";
    }
    if action == "purge" {
        body=json!({"ids":[a.two_labels,a.inbox_only,other.two_labels,99999999],"reason":"Compliance <purge>"}).to_string();
    }
    if matches!(action, "create" | "update") {
        body = match label {
            "invalid" => "{}".into(),
            "bad-json" => "{".into(),
            "typed" => r#"{"name":7}"#.into(),
            "null" => "null".into(),
            "folded" => {
                if action == "create" {
                    r#"{"NAME":"Folded","name":null,"retainDays":null} trailing"#.into()
                } else {
                    r#"{"NAME":"Folded","name":null,"description":"","DESCRIPTION":null} trailing"#
                        .into()
                }
            }
            "range" => r#"{"name":"Range","retainDays":-1}"#.into(),
            "foreign" if action == "create" => r#"{"name":"Foreign","domainId":99999999}"#.into(),
            _ => body,
        };
    }
    if action == "log_set" {
        body = match label {
            "invalid" => r#"{"messageTraceDays":"bad"}"#.into(),
            "bad-json" => "{".into(),
            "null" => "null".into(),
            "folded" => r#"{"MESSAGETRACEDAYS":5,"messageTraceDays":null} trailing"#.into(),
            _ => body,
        };
    }
    if action == "audit_set" {
        body = match label {
            "invalid" => "{".into(),
            "body-reason" => r#"{"level":"full"}"#.into(),
            "level" => r#"{"level":"invalid","reason":"why"}"#.into(),
            "typed" => r#"{"level":7,"reason":"why"}"#.into(),
            "null" => "null".into(),
            "folded" =>
                r#"{"LEVEL":"full","level":null,"REASON":"folded","reason":null,"reasonRequiredAreas":null} trailing"#.into(),
            "null-entry" =>
                r#"{"level":"lean","reason":"null entry","reasonRequiredAreas":[null,"audit"]}"#.into(),
            _ => body,
        };
    }
    if action == "search" {
        body = match label {
            "invalid" => "{}".into(),
            "bad-json" => "{".into(),
            "typed" => r#"{"keywords":7}"#.into(),
            "null" => "null".into(),
            "folded" => r#"{"KEYWORDS":"oracle","keywords":null} trailing"#.into(),
            "from-only" | "null-subject" => r#"{"fromAddr":"oracle@example.test"}"#.into(),
            "from-filter" => r#"{"keywords":"oracle","fromAddr":"missing"}"#.into(),
            "date-from" => r#"{"keywords":"oracle","dateFrom":"2100-01-01"}"#.into(),
            "date-to" => r#"{"keywords":"oracle","dateTo":"2020-01-01"}"#.into(),
            "date-invalid" => r#"{"keywords":"oracle","dateFrom":"not-a-date"}"#.into(),
            "mailboxes" => json!({"keywords":"oracle","mailboxIds":[a.mailbox]}).to_string(),
            "empty-mailboxes" => r#"{"keywords":"oracle","mailboxIds":[]}"#.into(),
            "null-mailbox" => r#"{"keywords":"oracle","mailboxIds":[null]}"#.into(),
            "kql" => r#"{"kql":"oracle AND (subject:oracle OR body:missing)"}"#.into(),
            "kql-mailbox" => r#"{"kql":"mailbox:compl2"}"#.into(),
            "kql-negated" => r#"{"kql":"NOT subject:oracle"}"#.into(),
            "kql-bad" => r#"{"kql":"("}"#.into(),
            "kql-unclosed" => r#"{"kql":"\"oracle"}"#.into(),
            "kql-space" => r#"{"kql":" "}"#.into(),
            "kql-length" => json!({"kql":"x".repeat(4097)}).to_string(),
            "kql-depth" => {
                json!({"kql":format!("{}oracle{}","(".repeat(33),")".repeat(33))}).to_string()
            }
            "kql-terms" => json!({"kql":vec!["oracle";129].join(" ")}).to_string(),
            "body-cap" => json!({"keywords":"x".repeat(70000)}).to_string(),
            _ => body,
        };
    }
    if action == "purge" {
        body = match label {
            "invalid" => r#"{"ids":["bad"],"reason":"Valid reason"}"#.into(),
            "bad-json" => "{".into(),
            "null" => "null".into(),
            "empty" => "{}".into(),
            "null-ids" => r#"{"ids":null,"reason":"Valid reason"}"#.into(),
            "null-entry" => r#"{"ids":[null],"reason":"Valid reason"}"#.into(),
            "duplicates" => {
                json!({"ids":[a.two_labels,a.two_labels,a.inbox_only],"reason":"Valid reason"})
                    .to_string()
            }
            "missing" => r#"{"ids":[99999999],"reason":"Valid reason"}"#.into(),
            "negative" => r#"{"ids":[-1,0],"reason":"Valid reason"}"#.into(),
            "short-reason" => json!({"ids":[a.two_labels],"reason":"short"}).to_string(),
            "unicode-reason" => json!({"ids":[a.two_labels],"reason":"猫猫猫猫"}).to_string(),
            "folded" => r#"{"IDS":[0,null],"REASON":"Valid reason","reason":null} trailing"#.into(),
            "too-many" => json!({"ids":vec![0;501],"reason":"Valid reason"}).to_string(),
            "body-cap" => json!({"ids":[a.two_labels],"reason":"x".repeat(70000)}).to_string(),
            _ => body,
        };
    }

    body=match (action,label){
        ("create","archive")=>r#"{"name":"Archive wave4b","description":"Archive test","retainDays":90,"action":"archive"}"#.into(),
        ("create","identity")=>r#"{"name":"New <policy>","description":"Evidence","retainDays":14,"createdBy":-42}"#.into(),
        ("create","alias")=>r#"{"name":"New","Name":"aliased"}"#.into(),
        ("create","duplicate")=>r#"{"name":"New","n\u0061me":"repeated"}"#.into(),
        ("update","alias")=>r#"{"name":"Fixed","RETAINDAYS":3}"#.into(),
        ("update","null-patch")=>r#"{"name":"New name","description":null,"retainDays":null}"#.into(),
        ("update","empty")=>r#"{"retainDays":null}"#.into(),
        ("audit_set","identity")=>r#"{"level":"full","reasonRequiredAreas":["roles","audit"],"reason":"Policy <change>","updatedBy":-42}"#.into(),
        ("audit_set","alias")=>r#"{"level":"full","reason":"Compliant","Level":"lean"}"#.into(),
        ("log_set","alias")=>r#"{"messageTraceDays":7,"MessageTraceDays":5}"#.into(),
        ("purge","identity")=>json!({"ids":[a.two_labels,a.inbox_only,other.two_labels,99999999],"reason":"Compliance <purge>","userId":-42}).to_string(),
        ("purge","alias")=>json!({"ids":[a.two_labels],"reason":"Compliance <purge>","IDſ":[other.two_labels]}).to_string(),
        ("search","alias")=>r#"{"keywords":"oracle","KEYWORDS":"ignored"}"#.into(),
        ("search","nul-malformed")=>r#" {"kql":"\"a\u0000b\"","keywords":"oracle","userId":-42} trailing"#.into(),
        ("search","nul")=>r#" {"kql":"\"a\u0000b\"","keywords":"oracle"}"#.into(),
        _=>body,
    };
    Input {
        method,
        path: external,
        body,
    }
}
