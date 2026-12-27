#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_jmap::{
    email_query_budget_guard::{validate, Page, QueryError, ReadableAccount},
    email_set_batch_cap_guard::{
        admit, Access, Batch, Denial, Draft, Limits, Protection, Scope, StoredMessage, Target,
        Update, WriteGrant,
    },
    http::{get, seen, ws_request},
};

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";

#[test]
fn mark_read_requires_the_exact_mail_capability_and_one_matching_call() {
    let call = json!(["Email/set", {
        "accountId":"42", "update":{"81":{"keywords":{"$seen":true}}}
    }, "mark"]);
    let classify = |using: Value, calls: Value| {
        seen::classify(
            json!({"using":using, "methodCalls":calls})
                .to_string()
                .as_bytes(),
        )
    };
    assert_eq!(
        classify(json!([CORE, MAIL]), json!([call])),
        Some(seen::SeenRequest {
            account_id: 42,
            message_id: 81,
            seen: seen::SeenValue::Flag(true),
            client_id: "mark".into(),
        })
    );
    for using in [
        json!([]),
        json!([CORE]),
        json!(["urn:setjoin:params:jmap:mail"]),
        json!([MAIL, null]),
        json!(MAIL),
    ] {
        assert!(classify(using, json!([call])).is_none());
    }
    assert!(classify(json!([MAIL]), json!([call, ["Core/echo", {}, "extra"]])).is_none());
    let mut wrong_method = call.clone();
    wrong_method[0] = json!("Email/get");
    assert!(classify(json!([MAIL]), json!([wrong_method])).is_none());
    for account in [
        json!("0"),
        json!("042"),
        json!(42),
        json!("9223372036854775808"),
    ] {
        let mut invalid = call.clone();
        invalid[1]["accountId"] = account;
        assert!(classify(json!([MAIL]), json!([invalid])).is_none());
    }
}

fn request_error(wire: &[u8]) -> Value {
    let Err(error) = ws_request::decode(wire) else {
        panic!("invalid batch decoded successfully");
    };
    let problem: Value = serde_json::from_str(&error).unwrap();
    assert_eq!(problem["@type"], "RequestError");
    assert_eq!(problem["requestId"], "batch");
    assert_eq!(problem["status"], 400);
    assert!(problem.get("methodResponses").is_none());
    problem
}

#[test]
fn websocket_rejects_a_malformed_later_call_and_preserves_the_request_id() {
    for last in [
        r#"[null, {}, "last"]"#,
        r#"["Core/echo", {}, 2]"#,
        r#"["Core/echo", {}]"#,
    ] {
        // Put the correlation field after the tuple that fails decoding.
        let wire = format!(
            r#"{{"@type":"Request","using":["{CORE}"],"methodCalls":[["Core/echo",{{}},"first"],{last}],"id":"batch"}}"#
        );
        let problem = request_error(wire.as_bytes());
        assert_eq!(problem["type"], "urn:ietf:params:jmap:error:notRequest");
    }
}

#[test]
fn websocket_request_size_includes_trailing_wire_bytes() {
    let mut wire = serde_json::to_vec(&json!({
        "@type":"Request", "id":"batch", "using":[CORE],
        "methodCalls":[["Core/echo", {}, "first"]]
    }))
    .unwrap();
    wire.resize(10_000_000, b' ');
    let request = ws_request::decode(&wire).unwrap();
    assert_eq!(request.calls.unwrap()[0].id, "first");

    wire.push(b' ');
    let problem = request_error(&wire);
    assert_eq!(problem["type"], "urn:ietf:params:jmap:error:limit");
    assert_eq!(problem["limit"], "maxSizeRequest");
}

#[test]
fn email_get_counts_malformed_ids_before_splitting_the_batch() {
    let mut ids: Vec<_> = (1..=255).map(|n| n.to_string()).collect();
    ids.push("bad".into());
    let classify = |ids: &[String]| {
        let args = json!({"accountId":"42", "ids":ids});
        get::classify_call(&args.to_string(), "read").unwrap().args
    };
    assert!(matches!(classify(&ids), get::GetArgs::Valid {
        ids: Some(valid), bad, too_many: false, ..
    } if valid.len() == 255 && bad == ["bad"]));
    ids.push("256".into());
    assert!(matches!(classify(&ids), get::GetArgs::Valid {
        ids: None, bad, too_many: true, ..
    } if bad.is_empty()));
}

fn read_access(ids: &[i64]) -> ReadableAccount<'_> {
    ReadableAccount {
        tenant_id: 7,
        account_id: 42,
        readable_mailbox_ids: ids,
    }
}

#[test]
fn query_checks_every_mailbox_before_disclosing_page_errors() {
    let mut args = json!({
        "accountId":"42", "limit":257,
        "filter":{"operator":"OR", "conditions":[
            {"inMailbox":"3"}, {"inMailboxOtherThan":["4","5"]}
        ]}
    });
    let query = |args: &Value| validate(7, Some(read_access(&[3, 4])), args);
    assert_eq!(query(&args), Err(QueryError::Unavailable));
    args["filter"]["conditions"][1]["inMailboxOtherThan"] = json!(["4"]);
    assert_eq!(query(&args), Err(QueryError::InvalidLimit));
    args["limit"] = json!(256);
    assert_eq!(
        query(&args),
        Ok(Page {
            position: 0,
            limit: 256
        })
    );
    assert_eq!(validate(7, None, &args), Err(QueryError::Unavailable));
    assert_eq!(
        validate(8, Some(read_access(&[3, 4])), &args),
        Err(QueryError::Unavailable)
    );
    args["accountId"] = json!("43");
    assert_eq!(query(&args), Err(QueryError::Unavailable));
}

#[test]
fn query_rejects_empty_or_overlong_read_scopes_without_truncation() {
    let args = json!({"accountId":"42", "filter":{"inMailbox":"4096"}});
    let query = |ids: &[i64]| validate(7, Some(read_access(ids)), &args);
    let ids: Vec<_> = (1..=4097).collect();
    assert_eq!(
        query(&ids[..4096]),
        Ok(Page {
            position: 0,
            limit: 50
        })
    );
    assert_eq!(query(&ids), Err(QueryError::Unavailable));
    assert_eq!(query(&[]), Err(QueryError::Unavailable));
    assert_eq!(query(&[4096, 0]), Err(QueryError::Unavailable));
}

const ACCOUNT: Scope = Scope {
    tenant_id: 7,
    account_id: 42,
};
const ACCESS: Access = Access {
    tenant_id: 7,
    actor_id: 19,
    guest: false,
    impersonated: false,
    agent: false,
    grant: Some(WriteGrant {
        scope: ACCOUNT,
        actor_id: 19,
        can_write_drafts: true,
    }),
};
const LIMITS: Limits = Limits {
    max_create: 128,
    max_update: 128,
    max_destroy: 128,
    max_objects: 128,
    max_attachments: 10,
    max_blob_bytes: 1024,
    max_mime_bytes: 4096,
    max_recipients: 10,
};

fn target(message_id: i64, scope: Scope, protection: Protection) -> Target {
    Target {
        message_id,
        current: Some(StoredMessage {
            scope,
            message_id,
            is_draft: false,
            protection: Some(protection),
        }),
    }
}

#[test]
fn email_set_shares_one_object_budget_across_all_phases() {
    let creates = [Draft {
        raw_mime_bytes: 100,
        attachments: &[],
        to: 1,
        cc: 0,
        bcc: 0,
    }];
    let updates = [Update {
        target: target(1, ACCOUNT, Protection::Clear),
        replacement: None,
    }];
    let destroys: Vec<_> = (2..=128)
        .map(|id| target(id, ACCOUNT, Protection::Clear))
        .collect();
    let check = |destroy: &[Target], limits| {
        admit(
            ACCOUNT,
            ACCESS,
            limits,
            Batch {
                create: &creates,
                update: &updates,
                destroy,
            },
        )
    };
    assert_eq!(check(&destroys[..126], LIMITS), Ok(()));
    assert_eq!(check(&destroys, LIMITS), Err(Denial::TooManyObjects));
    assert_eq!(
        check(
            &destroys[..126],
            Limits {
                max_destroy: 125,
                ..LIMITS
            }
        ),
        Err(Denial::TooManyObjects)
    );
}

#[test]
fn email_set_binds_grants_to_the_actor_and_checks_late_targets_before_protection() {
    let other = Scope {
        account_id: 43,
        ..ACCOUNT
    };
    let clear = target(1, ACCOUNT, Protection::Clear);
    let held = target(1, ACCOUNT, Protection::LegalHold);
    let local = target(2, ACCOUNT, Protection::Clear);
    let check = |scope, access, destroy: &[Target]| {
        admit(
            scope,
            access,
            LIMITS,
            Batch {
                destroy,
                ..Batch::default()
            },
        )
    };
    assert_eq!(check(ACCOUNT, ACCESS, &[clear, local]), Ok(()));
    assert_eq!(
        check(ACCOUNT, ACCESS, &[held, local]),
        Err(Denial::Protected)
    );
    let foreign = target(2, other, Protection::Clear);
    assert_eq!(
        check(ACCOUNT, ACCESS, &[held, foreign]),
        Err(Denial::Forbidden)
    );
    assert_eq!(check(other, ACCESS, &[foreign]), Err(Denial::Forbidden));
    for access in [
        Access {
            grant: None,
            ..ACCESS
        },
        Access {
            actor_id: 20,
            ..ACCESS
        },
        Access {
            tenant_id: 8,
            ..ACCESS
        },
        Access {
            guest: true,
            ..ACCESS
        },
        Access {
            impersonated: true,
            ..ACCESS
        },
        Access {
            agent: true,
            ..ACCESS
        },
    ] {
        assert_eq!(
            check(ACCOUNT, access, &[clear, local]),
            Err(Denial::Forbidden)
        );
    }
}
