//! Raw eDiscovery HTTP inputs, including malformed and overlapping fields.
use super::{fixture, json, BoxError, Value};

pub(super) struct Input {
    pub(super) method: &'static str,
    pub(super) path: String,
    pub(super) body: String,
}

pub(crate) const ROUTES: &[crate::compliance_routes::Registration] = &[
    ("export", "GET", "/admin/ediscovery/export"),
    ("start", "POST", "/admin/ediscovery/search"),
    ("list", "GET", "/admin/ediscovery/cases"),
    ("get", "GET", "/admin/ediscovery/cases/{id}"),
    ("search", "GET", "/admin/ediscovery/{id}"),
    ("hold", "POST", "/admin/ediscovery/hold"),
    ("release", "POST", "/admin/ediscovery/release"),
    ("close", "POST", "/admin/ediscovery/cases/{id}/close"),
    ("associate", "POST", "/admin/ediscovery/cases/associate"),
    ("delete", "DELETE", "/admin/ediscovery/cases/{id}"),
    ("update", "PUT", "/admin/ediscovery/cases/{id}"),
    ("create", "POST", "/admin/ediscovery/cases"),
];

pub(super) fn request(a: &fixture::Account, action: &str, label: &str) -> Result<Input, BoxError> {
    let (method, path) = crate::compliance_routes::endpoint(ROUTES, action);
    let body = match action {
        "start" => match label {
            "precise-mailbox" => {
                r#"{"name":"Precision","keywords":"oracle","mailboxIds":[9007199254740993],"caseId":970001}"#
            }
            "kql-unicode" => r#"{"name":"Error quote","kql":"oracle)\u00a0x","caseId":970001}"#,
            "kql" => {
                r#"{"name":"Boolean search","kql":"(oracle AND (subject:\"oracle\" OR body:missing)) AND NOT from:nobody AND date:2020-01-01..2100-01-01","caseId":970001}"#
            }
            "mailboxes" => {
                r#"{"name":"Mailbox filter","keywords":"oracle","mailboxIds":[99999999],"caseId":970001}"#
            }
            "date-to" => {
                r#"{"name":"Date filter","keywords":"oracle","dateTo":"2020-01-01","caseId":970001}"#
            }
            "date-from" => {
                r#"{"name":"Date filter","keywords":"oracle","dateFrom":"2100-01-01","caseId":970001}"#
            }
            "from-filter" => {
                r#"{"name":"From filter","keywords":"oracle","fromAddr":"nobody@test","caseId":970001}"#
            }
            _ => r#"{"name":"Search <A>","keywords":"oracle","caseId":970001}"#,
        },
        "close" => match label {
            "bad-json" => "{",
            "typed" => r#"{"reason":7}"#,
            "empty" => "{}",
            "null" => "null",
            "folded" => r#"{"REASON":"First","reason":null} trailing"#,
            _ => r#"{"reason":"Investigation <complete>"}"#,
        },
        "associate" => match label {
            "invalid" => "{}",
            "bad-json" => "{",
            "typed" => r#"{"searchId":"980001","caseId":970001}"#,
            "missing-search" => r#"{"searchId":99999999,"caseId":970001}"#,
            "missing-case" => r#"{"searchId":980001,"caseId":99999999}"#,
            "closed" => r#"{"searchId":980001,"caseId":970002}"#,
            "folded" => r#"{"SEARCHID":980001,"CaseId":970001} trailing"#,
            _ => r#"{"searchId":980001,"caseId":970001}"#,
        },
        "update" => match label {
            "bad-json" => "{",
            "empty" => "{}",
            "typed" => r#"{"description":7}"#,
            "null" => r#"{"name":"replacement","name":null}"#,
            "folded" => r#"{"NAME":"Folded","description":"x","DESCRIPTION":null} trailing"#,
            "empty-name" => r#"{"name":""}"#,
            "clear" => r#"{"description":""}"#,
            _ => r#"{"name":"Renamed <Case>","description":""}"#,
        },
        "create" => match label {
            "invalid" => "{}",
            "bad-json" => "{",
            "typed" => r#"{"name":7}"#,
            "null" => "null",
            "folded" => r#"{"NAME":"Casefold","Description":null,"ignored":true} trailing"#,
            _ => r#"{"name":"New <Case>","description":"Evidence"}"#,
        },
        "export" | "list" | "get" | "search" | "hold" | "release" | "delete" => "",
        _ => return Err("unknown eDiscovery action".into()),
    };
    let mut body = body.to_owned();
    if action == "start" {
        let mut query = json!({"name":"Search <A>","keywords":"oracle","caseId":970001});
        let kql = match label {
            "kql-field" => Some("subject:".to_owned()),
            "kql-mailbox" => Some("mailbox:compl1".to_owned()),
            "kql-negated-subject" => Some("NOT subject:oracle".to_owned()),
            "kql-negated-body" => Some("NOT body:oracle".to_owned()),
            "kql-mixed" => Some("oracle AND subject:oracle OR missing".to_owned()),
            "kql-empty" => Some(" ".to_owned()),
            "kql-depth" => Some(format!("{}oracle{}", "(".repeat(33), ")".repeat(33))),
            "kql-terms" => Some(vec!["oracle"; 129].join(" ")),
            "kql-length" => Some("x".repeat(4097)),
            "kql-quote" => Some("subject:\"oracle\"".to_owned()),
            "kql-date-empty" => Some("date:\"\"".to_owned()),
            "kql-control" => Some("oracle)\u{7}".to_owned()),
            "kql-trailing-operator" => Some("oracle AND".to_owned()),
            "kql-unclosed-quote" => Some("\"oracle".to_owned()),
            "kql-ignores-filters" => Some("oracle".to_owned()),
            _ => None,
        };
        if let Some(kql) = kql {
            query["kql"] = json!(kql);
            query["keywords"] = json!("");
            if label == "kql-ignores-filters" {
                query["fromAddr"] = json!("nobody@test");
                query["dateFrom"] = json!("2100-01-01");
                query["mailboxIds"] = json!([99999999]);
            }
            body = query.to_string();
        }
        match label {
            "invalid" => query = json!({}),
            "typed" => query = json!({"keywords":7}),
            "null" => query = Value::Null,
            "no-case" => {
                query.as_object_mut().unwrap().remove("caseId");
            }
            "missing-case" => query["caseId"] = json!(99999999),
            "case-zero" => query["caseId"] = json!(0),
            "from-only" => {
                query["keywords"] = json!("");
                query["fromAddr"] = json!("oracle");
            }
            "date-invalid" => query["dateFrom"] = json!("not-a-date"),
            "mailboxes-empty" => query["mailboxIds"] = json!([]),
            "mailboxes-null-entry" => query["mailboxIds"] = json!([null]),
            _ => {}
        }
        if matches!(
            label,
            "invalid"
                | "typed"
                | "null"
                | "no-case"
                | "missing-case"
                | "case-zero"
                | "from-only"
                | "date-invalid"
                | "mailboxes-empty"
                | "mailboxes-null-entry"
        ) {
            body = query.to_string();
        }
        if label == "bad-json" {
            body = "{".into();
        }
        if label == "folded" {
            body =
                r#"{"NAME":"Folded","KEYWORDS":"oracle","caseID":970001,"keywords":null} trailing"#
                    .into();
        }
    }
    if matches!(action, "hold" | "release") {
        body = match label {
            "invalid" => r#"{"ids":["bad"]}"#.into(),
            "empty" => "{}".into(),
            "null" => r#"{"ids":null}"#.into(),
            "null-body" => "null".into(),
            "empty-list" => r#"{"ids":[]}"#.into(),
            "duplicates" => json!({"ids":[a.two_labels,a.two_labels]}).to_string(),
            "mixed" => json!({"ids":[a.two_labels,99999999]}).to_string(),
            "null-entry" => json!({"ids":[null,a.two_labels]}).to_string(),
            "negative" => r#"{"ids":[-1]}"#.into(),
            "folded" => format!("{{\"IDS\":[{}],\"ids\":null}} trailing", a.two_labels),
            "huge" => r#"{"ids":[9223372036854775808]}"#.into(),
            _ => json!({"ids":[a.two_labels,a.inbox_only]}).to_string(),
        };
    }
    body = match label {
        "oversize" => format!(
            r#"{{"name":"{}","keywords":"oracle"}}"#,
            "x".repeat(1 << 20)
        ),
        "alias-create" => r#"{"name":"first","NAME":"second"}"#.into(),
        "identity" => r#"{"name":"New <Case>","description":"Evidence","createdBy":-42}"#.into(),
        "alias-patch" => r#"{"name":"new","Name":"conflict"}"#.into(),
        "extra-hold" => json!({"ids":[a.two_labels],"extra":"ignore"}).to_string(),
        "alias-search" => {
            r#"{"name":"title","keywords":"oracle","KEYWORDS":"conflict","caseId":970001}"#.into()
        }
        "extra-associate" => r#"{"searchId":980001,"caseId":970001,"ignored":42}"#.into(),
        "alias-close" => r#"{"reason":"ok","REASON":"conflict"}"#.into(),
        "duplicate-key" => r#"{"name":"first","n\u0061me":"later"}"#.into(),
        "unpaired" => r#"{"name":"\ud800"}"#.into(),
        _ => body,
    };
    let target = match (action, label) {
        ("search", "invalid") => "bad",
        ("search", "missing") => "99999999",
        ("search", _) => "980001",
        (_, label) => match label {
            "invalid" => "bad",
            "missing" => "99999999",
            "null-description" => "970003",
            "closed" => "970002",
            _ => "970001",
        },
    };
    let mut external = path.replace("{id}", target)
        + if action == "list" && label == "invalid" {
            "?limit=-1&offset=wat"
        } else {
            ""
        };
    let mut export_ids = format!("{},{}", a.two_labels, a.inbox_only);
    if action == "export" {
        let case = match label {
            "missing-case" => "99999999",
            "closed" => "970002",
            "invalid" => "bad",
            _ => "970001",
        };
        export_ids = match label {
            "byte-ids" => "invalid-byte-ids".into(),
            "empty-numeric" => "wat,0,-1".into(),
            "mixed" => format!("{},wat", a.two_labels),
            "duplicates" => format!("{},{},{}", a.two_labels, a.two_labels, a.inbox_only),
            "unbound" | "unbound-id" => "99999999".into(),
            "too-many" => vec!["0"; 501].join(","),
            _ => export_ids,
        };
        external += &match label {
            "byte-ids" => "?ids=%ff%e2%82&caseId=970001".into(),
            "semicolon" => "?ids=wat;ignored&caseId=970001".into(),
            "bad-escape" => "?ids=%ZZ&caseId=970001".into(),
            "missing-ids" => "?caseId=970001".into(),
            "missing-case-id" => format!("?ids={export_ids}"),
            _ => format!(
                "?ids={export_ids}&caseId={case}{}",
                if label == "pst" { "&format=pst" } else { "" }
            ),
        };
    }
    Ok(Input {
        method,
        path: external,
        body,
    })
}
