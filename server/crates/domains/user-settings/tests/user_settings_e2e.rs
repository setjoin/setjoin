#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_contracts::json::parse_json;
use setjoin_http_wire::{
    mapi_notification::Session,
    mapi_nspi::SessionContext,
    mapi_oof_rule_props::{self as oof, Error, OofTemplate, Policy, Validator},
    mapi_session_engine::SessionScope,
};
use setjoin_user_settings::{prefs, settings, sql, sync::SyncPut};

#[test]
fn login_history_keeps_the_scoped_total_when_the_page_is_empty() {
    let query = sql::LOGIN_HISTORY.sql;
    assert!(query.contains(
        "FROM login_events WHERE user_id = $1 AND ($5 = '' OR success = ($5 = 'success'))"
    ));
    assert!(query.contains("FROM (SELECT COUNT(*) AS total FROM matched) counts LEFT JOIN"));
    assert!(query.contains("FROM matched ORDER BY occurred_at DESC, id DESC LIMIT $2 OFFSET $3"));
    assert!(query.ends_with("ORDER BY occurred_at DESC, id DESC"));
}

#[test]
fn login_history_formats_both_event_and_summary_instants_in_utc() {
    assert!(sql::LOGIN_HISTORY
        .sql
        .contains("to_char(occurred_at AT TIME ZONE 'UTC',"));
    assert!(sql::LOGIN_HISTORY_SUMMARY
        .sql
        .contains("to_char(MIN(occurred_at) AT TIME ZONE 'UTC',"));
}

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
fn undo_send_clamps_writes_but_preserves_stored_values_on_read() {
    for (requested, expected) in [
        (i64::MIN, 5),
        (4, 5),
        (5, 5),
        (17, 17),
        (30, 30),
        (31, 30),
        (i64::MAX, 30),
    ] {
        assert_eq!(settings::clamp_delay(requested), expected);
        let body: Value = parse_json(settings::undo_body(requested).as_bytes()).unwrap();
        assert_eq!(body, json!({"undoSendDelay": requested}));
    }
    // Note: full HTTP GET round-trip coverage for undo_get() lives in setjoind's suite_settings
    // (settings_a::undo_get_negative / settings_a::undo_get_max_integer); avoid nested cargo calls here.
}

#[test]
fn offline_sync_distinguishes_opt_in_only_from_complete_preferences() {
    let mut update = SyncPut::default();
    assert!(!update.valid());
    update.opt_in = Some(false);
    assert!(update.valid());
    update.window_days = Some(0);
    assert!(!update.valid());
    update.background = Some(false);
    update.network = Some("any".into());
    assert!(!update.valid());
    update.prefetch = Some("always".into());
    assert!(update.valid());
    update.window_days = Some(i64::from(i32::MAX));
    assert!(update.valid());
    for days in [-1, i64::from(i32::MAX) + 1, 4_294_967_326, i64::MAX] {
        update.window_days = Some(days);
        assert!(!update.valid(), "window_days = {days}");
    }
    update.window_days = None;
    assert!(!update.valid());
    update.opt_in = None;
    assert!(update.valid());
    update.prefetch = Some("any".into());
    assert!(!update.valid());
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
