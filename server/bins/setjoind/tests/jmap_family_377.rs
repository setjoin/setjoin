//! Reminders through mounted JMAP HTTP and WebSocket routes.
use crate::jmap_family_oracle::{run, Case};
use setjoin_conformance::harness::BoxError;

const SEED_OWN_AND_FOREIGN_REMINDER: &[&str] = &[
    "WITH source AS (INSERT INTO messages (mailbox_id,folder_id,message_id,subject,from_addr,size_bytes,thread_id,raw_ref,received_at,is_flagged) VALUES ({a.mailbox},get_tag_id('Inbox',{a.mailbox}),'<flag@rem.test>','Own reminder','boss@rem.test',100,'thr-flag','s3://flag',now(),TRUE) RETURNING id) INSERT INTO reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body) SELECT {a.mailbox}, 'flag', id, '2026-01-01T00:00:00Z'::timestamptz, '2026-01-01T00:00:00Z'::timestamptz, 'Follow up', NULL FROM source RETURNING id",
    "INSERT INTO reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body) VALUES ({f.mailbox}, 'flag', 102, '2026-01-01T00:00:00Z'::timestamptz, '2026-01-01T00:00:00Z'::timestamptz, 'Foreign reminder', 'Foreign body') RETURNING id",
];

const SEED_OWN_REMINDER: &[&str] = &[
    "INSERT INTO reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body) VALUES ({a.mailbox}, 'flag', 101, '2026-01-01T00:00:00Z'::timestamptz, '2026-01-01T00:00:00Z'::timestamptz, 'Own reminder', 'Body') RETURNING id",
];

const SEED_TWO_OWN_REMINDERS: &[&str] = &[
    "INSERT INTO reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body) VALUES ({a.mailbox}, 'flag', 101, '2026-01-01T00:00:00Z'::timestamptz, '2026-01-01T00:00:00Z'::timestamptz, 'First reminder', 'Body 1') RETURNING id",
    "INSERT INTO reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body) VALUES ({a.mailbox}, 'task', 102, '2026-01-01T00:01:00Z'::timestamptz, '2026-01-01T00:01:00Z'::timestamptz, 'Second reminder', 'Body 2') RETURNING id",
];

const SEED_FOREIGN_REMINDER: &[&str] = &[
    "INSERT INTO reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body) VALUES ({f.mailbox}, 'flag', 102, '2026-01-01T00:00:00Z'::timestamptz, '2026-01-01T00:00:00Z'::timestamptz, 'Foreign reminder', 'Foreign body') RETURNING id",
];

const SEED_DELEGATE_FULL: &[&str] = &[
    "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) VALUES ({f.mailbox}, {a.user}, 'full_access', {f.user})",
];

const REMINDER_GET_SUCCESS: Case = Case {
    seed: SEED_OWN_AND_FOREIGN_REMINDER,
    absent: &["{seed.1}", "Foreign reminder"],
    ..Case::new(
        "reminder",
        "reminder-get-success",
        "success",
        "Reminder/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/get",{"accountId":"{a.mailbox}","limit":50},"c1"]]}"#,
    )
};

const REMINDER_GET_CROSS_TENANT: Case = Case {
    seed: SEED_FOREIGN_REMINDER,
    absent: &["{seed.0}", "Foreign reminder"],
    ..Case::new(
        "reminder",
        "reminder-get-cross-tenant",
        "cross-tenant",
        "Reminder/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/get",{"accountId":"{f.mailbox}"},"c1"]]}"#,
    )
};

const REMINDER_GET_INVALID: Case = Case {
    ..Case::new(
        "reminder",
        "reminder-get-invalid-input",
        "invalid-input",
        "Reminder/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/get",{"accountId":"{a.mailbox}","limit":"bad"},"c1"]]}"#,
    )
};

const REMINDER_GET_DELEGATE_PERSONAL: Case = Case {
    seed: SEED_DELEGATE_FULL,
    ..Case::new(
        "reminder",
        "reminder-get-delegate-personal",
        "delegate-personal",
        "Reminder/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/get",{"accountId":"{f.mailbox}"},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_SUCCESS: Case = Case {
    seed: SEED_OWN_REMINDER,
    notify: &["tag:{a.mailbox}"],
    ..Case::new(
        "reminder",
        "reminder-dismiss-success",
        "success",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{a.mailbox}","reminderId":"{seed.0}"},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_ALL: Case = Case {
    seed: SEED_TWO_OWN_REMINDERS,
    notify: &["tag:{a.mailbox}"],
    ..Case::new(
        "reminder",
        "reminder-dismiss-all",
        "success",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{a.mailbox}","all":true},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_REPEAT: Case = Case {
    repeat: true,
    seed: SEED_OWN_REMINDER,
    notify: &["tag:{a.mailbox}"],
    ..Case::new(
        "reminder",
        "reminder-dismiss-repeat",
        "repeat",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{a.mailbox}","reminderId":"{seed.0}"},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_CROSS_TENANT: Case = Case {
    seed: SEED_FOREIGN_REMINDER,
    ..Case::new(
        "reminder",
        "reminder-dismiss-cross-tenant",
        "cross-tenant",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{f.mailbox}","reminderId":"{seed.0}"},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_FOREIGN: Case = Case {
    seed: SEED_FOREIGN_REMINDER,
    ..Case::new(
        "reminder",
        "reminder-dismiss-foreign-object",
        "foreign-object",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{a.mailbox}","reminderId":"{seed.0}"},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_INVALID: Case = Case {
    ..Case::new(
        "reminder",
        "reminder-dismiss-invalid-input",
        "invalid-input",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{a.mailbox}","reminderId":"bad"},"c1"]]}"#,
    )
};

const REMINDER_DISMISS_DELEGATE_PERSONAL: Case = Case {
    seed: SEED_DELEGATE_FULL,
    ..Case::new(
        "reminder",
        "reminder-dismiss-delegate-personal",
        "delegate-personal",
        "Reminder/dismiss",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/dismiss",{"accountId":"{f.mailbox}","all":true},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_SUCCESS: Case = Case {
    seed: SEED_OWN_REMINDER,
    notify: &["tag:{a.mailbox}"],
    ..Case::new(
        "reminder",
        "reminder-snooze-success",
        "success",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{a.mailbox}","reminderId":"{seed.0}","until":"2099-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_REPEAT: Case = Case {
    repeat: true,
    seed: SEED_OWN_REMINDER,
    notify: &["tag:{a.mailbox}"],
    ..Case::new(
        "reminder",
        "reminder-snooze-repeat",
        "repeat",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{a.mailbox}","reminderId":"{seed.0}","until":"2099-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_CROSS_TENANT: Case = Case {
    seed: SEED_FOREIGN_REMINDER,
    ..Case::new(
        "reminder",
        "reminder-snooze-cross-tenant",
        "cross-tenant",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{f.mailbox}","reminderId":"{seed.0}","until":"2099-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_FOREIGN: Case = Case {
    seed: SEED_FOREIGN_REMINDER,
    ..Case::new(
        "reminder",
        "reminder-snooze-foreign-object",
        "foreign-object",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{a.mailbox}","reminderId":"{seed.0}","until":"2099-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_INVALID: Case = Case {
    seed: SEED_OWN_REMINDER,
    ..Case::new(
        "reminder",
        "reminder-snooze-invalid-input",
        "invalid-input",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{a.mailbox}","reminderId":"{seed.0}","until":"2000-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_INVALID_ID: Case = Case {
    ..Case::new(
        "reminder",
        "reminder-snooze-invalid-id",
        "invalid-input",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{a.mailbox}","reminderId":"bad","until":"2099-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const REMINDER_SNOOZE_DELEGATE_PERSONAL: Case = Case {
    seed: SEED_DELEGATE_FULL,
    ..Case::new(
        "reminder",
        "reminder-snooze-delegate-personal",
        "delegate-personal",
        "Reminder/snooze",
        r#"{"using":["urn:ietf:params:jmap:core","urn:setjoin:params:jmap:reminders"],"methodCalls":[["Reminder/snooze",{"accountId":"{f.mailbox}","reminderId":"1","until":"2099-01-01T00:00:00Z"},"c1"]]}"#,
    )
};

const MAIL_REVOKED: &[&str] =
    &["INSERT INTO user_app_entitlements (user_id,app,enabled) VALUES ({a.user},'mail',false)"];
const REVOKED_DISMISS: Case = Case {
    name: "reminder-dismiss-revoked",
    kind: "foreign-object",
    between: MAIL_REVOKED,
    notify: &[],
    ..REMINDER_DISMISS_SUCCESS
};
const REVOKED_SNOOZE: Case = Case {
    name: "reminder-snooze-revoked",
    kind: "foreign-object",
    between: MAIL_REVOKED,
    notify: &[],
    ..REMINDER_SNOOZE_SUCCESS
};

macro_rules! jmap_test {
    ($name:ident, $case:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), BoxError> {
            run(&$case).await
        }
    };
}

jmap_test!(reminder_dismiss_revoked, REVOKED_DISMISS);
jmap_test!(reminder_snooze_revoked, REVOKED_SNOOZE);
jmap_test!(reminder_get_success, REMINDER_GET_SUCCESS);
jmap_test!(reminder_get_cross_tenant, REMINDER_GET_CROSS_TENANT);
jmap_test!(reminder_get_invalid_input, REMINDER_GET_INVALID);
jmap_test!(
    reminder_get_delegate_personal,
    REMINDER_GET_DELEGATE_PERSONAL
);

jmap_test!(reminder_dismiss_success, REMINDER_DISMISS_SUCCESS);
jmap_test!(reminder_dismiss_all, REMINDER_DISMISS_ALL);
jmap_test!(reminder_dismiss_repeat, REMINDER_DISMISS_REPEAT);
jmap_test!(reminder_dismiss_cross_tenant, REMINDER_DISMISS_CROSS_TENANT);
jmap_test!(reminder_dismiss_foreign_object, REMINDER_DISMISS_FOREIGN);
jmap_test!(reminder_dismiss_invalid_input, REMINDER_DISMISS_INVALID);
jmap_test!(
    reminder_dismiss_delegate_personal,
    REMINDER_DISMISS_DELEGATE_PERSONAL
);

jmap_test!(reminder_snooze_success, REMINDER_SNOOZE_SUCCESS);
jmap_test!(reminder_snooze_repeat, REMINDER_SNOOZE_REPEAT);
jmap_test!(reminder_snooze_cross_tenant, REMINDER_SNOOZE_CROSS_TENANT);
jmap_test!(reminder_snooze_foreign_object, REMINDER_SNOOZE_FOREIGN);
jmap_test!(reminder_snooze_invalid_input, REMINDER_SNOOZE_INVALID);
jmap_test!(reminder_snooze_invalid_id, REMINDER_SNOOZE_INVALID_ID);
jmap_test!(
    reminder_snooze_delegate_personal,
    REMINDER_SNOOZE_DELEGATE_PERSONAL
);
