#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_contracts::json::parse_json;
use setjoin_http_wire::{
    mapi_notification::Session,
    mapi_nspi::SessionContext,
    mapi_oof_rule_props::{self as oof, Error, OofTemplate, Policy, Validator},
    mapi_session_engine::SessionScope,
};
use setjoin_sql_catalog::{SqlScope, Type};
use setjoin_user_settings::{prefs, settings, sql};

#[test]
fn automatic_replies_start_disabled_without_content_or_schedule() {
    let defaults: Value = parse_json(prefs::VACATION_DEFAULT.as_bytes()).unwrap();
    assert_eq!(
        defaults,
        json!({
            "enabled": false,
            "subject": "",
            "body_internal": "",
            "body_internal_html": "",
            "body_external": "",
            "body_external_html": "",
            "start_date": null,
            "end_date": null,
            "external_audience": "all"
        })
    );
}

#[test]
fn external_audience_requires_an_exact_supported_value() {
    for audience in ["none", "contacts", "all"] {
        assert!(prefs::valid_external_audience(audience), "{audience:?}");
    }
    for audience in [
        "",
        "everyone",
        "Contacts",
        " all",
        "none\n",
        "all\0",
        "contacts,all",
    ] {
        assert!(!prefs::valid_external_audience(audience), "{audience:?}");
    }
}

// Remote image loading is controlled by Webmail's inbound sanitizer.
// The settings domain validates the separate read-receipt privacy choice.
#[test]
fn receipt_policy_rejects_ambiguous_consent() {
    for policy in ["ask", "never", "always"] {
        assert!(prefs::valid_read_receipt_policy(policy), "{policy:?}");
    }
    for policy in ["", "true", "Always", "always ", "always\0never"] {
        assert!(!prefs::valid_read_receipt_policy(policy), "{policy:?}");
    }
}

#[test]
fn signature_cap_excludes_the_edited_alias_and_is_scoped_to_its_owner() {
    assert_eq!(settings::MAX_SIGNATURES, 100);
    assert_eq!(sql::SIGNATURE_OTHERS.params, &[Type::INT8, Type::TEXT]);
    assert!(sql::SIGNATURE_OTHERS
        .sql
        .contains("WHERE user_id = $1 AND alias_email <> $2"));
    assert!(sql::SIGNATURE_LIST.sql.contains("WHERE user_id = $1"));
    assert!(sql::SIGNATURE_DELETE
        .sql
        .contains("WHERE id = $2::bigint AND user_id = $1::bigint"));
    for contract in [
        sql::SIGNATURE_LIST,
        sql::SIGNATURE_OTHERS,
        sql::SIGNATURE_PUT,
        sql::SIGNATURE_DELETE,
    ] {
        assert_eq!(contract.scope, SqlScope::UserScoped, "{}", contract.id);
    }
}

#[test]
fn automatic_replies_resolve_the_users_primary_mailbox_before_mailbox_access() {
    assert_eq!(sql::PRIMARY_MAILBOX.scope, SqlScope::UserScoped);
    assert!(sql::PRIMARY_MAILBOX
        .sql
        .contains("WHERE user_id = $1 AND is_primary = TRUE"));
    assert_eq!(sql::VACATION_GET.scope, SqlScope::MailboxReadOnly);
    assert_eq!(sql::VACATION_PUT.scope, SqlScope::MailboxReadWrite);
    assert!(sql::VACATION_GET.sql.contains("get_vacation($1)"));
    assert!(sql::VACATION_PUT.sql.contains("set_vacation($1::bigint,"));
}

fn scope(mailbox_id: i64, dn: &'static str) -> SessionScope<'static> {
    SessionScope::new(
        SessionContext::new(1, "Staff", [1; 16]).unwrap(),
        Session {
            mailbox_id,
            session_id: 7,
        },
        dn,
        [2; 16],
    )
    .unwrap()
}

fn validator(owner: SessionScope<'static>, template: Option<OofTemplate>) -> Validator<'static> {
    Validator::new(
        owner,
        Policy {
            mailbox: "alice@example.org",
            internal_domains: &["example.org"],
            aliases: &[],
            forwarding: oof::Forwarding::Disabled,
            oof_template: template,
        },
    )
    .unwrap()
}

#[test]
fn oof_switch_accepts_only_boolean_bytes_from_the_bound_mailbox() {
    let alice = scope(11, "/o=Example/cn=Alice");
    let bob = scope(22, "/o=Example/cn=Bob");
    let v = validator(alice, None);
    let switch = oof::OUT_OF_OFFICE_STATE;
    assert_eq!(v.validate_oof(alice, switch, &[0]), Ok(false));
    assert_eq!(v.validate_oof(alice, switch, &[1]), Ok(true));
    for invalid in [&[][..], &[2], &[1, 0]] {
        assert_eq!(
            v.validate_oof(alice, switch, invalid),
            Err(Error::InvalidValue)
        );
    }
    for value in [0, 1] {
        assert_eq!(
            v.validate_oof(bob, switch, &[value]),
            Err(Error::WrongSession)
        );
    }
}

#[test]
fn oof_rule_requires_the_approved_template_and_reply_history() {
    let alice = scope(11, "/o=Example/cn=Alice");
    let template = OofTemplate {
        folder_id: 17,
        message_id: 23,
        guid: [3; 16],
    };
    let v = validator(alice, Some(template));
    // One OP_OOF_REPLY, 41 bytes including its nine-byte action header.
    let mut action = vec![1, 0, 41, 0, 4];
    action.extend([0; 8]);
    action.extend(template.folder_id.to_le_bytes());
    action.extend(template.message_id.to_le_bytes());
    action.extend(template.guid);

    let check = |validator: &Validator<'_>, state: u32, actions: &[u8]| {
        validator.validate_rule(
            alice,
            &[
                (oof::RULE_NAME, b"O\0O\0F\0\0\0"),
                (oof::RULE_SEQUENCE, &1_i32.to_le_bytes()),
                (oof::RULE_STATE, &state.to_le_bytes()),
                (oof::RULE_ACTIONS, actions),
            ],
        )
    };
    let enabled = oof::ST_ENABLED | oof::ST_ONLY_WHEN_OOF;
    let state = enabled | oof::ST_KEEP_OOF_HIST;
    assert_eq!(check(&v, state, &action), Ok(()));
    assert_eq!(check(&v, enabled, &action), Err(Error::InvalidAction));
    assert_eq!(
        check(&validator(alice, None), state, &action),
        Err(Error::InvalidTemplate)
    );
    assert_eq!(
        check(&v, state, &vec![0; oof::MAX_PROGRAM_BYTES + 1]),
        Err(Error::LimitExceeded)
    );
    *action.last_mut().unwrap() ^= 1;
    assert_eq!(check(&v, state, &action), Err(Error::InvalidTemplate));
}
