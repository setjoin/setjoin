//! Slice `settings-b` (#307): `/user/notification-preferences`, `/user/vip-senders`,
//! `/user/automatic-replies` and `/user/approval-delegation` (GET and PUT each).
use super::{deadline, done, invalid, mailbox_envelope, s, user_envelope};
use setjoin_authz::principals::{MutateCapability, ReadCapability, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};

// ---- notification preferences ----

pub fn valid_read_receipt_policy(v: &str) -> bool {
    matches!(v, "ask" | "always" | "never")
}
pub fn valid_chat_notifications(v: &str) -> bool {
    matches!(v, "all" | "mentions" | "off")
}

pub async fn notification_get(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::NOTIFICATION_GET, &[&uid])
        .await?;
    let render = |r: &Row| -> Option<String> {
        let mut out = String::from("{");
        if let Some(fp) = r.try_get::<_, Option<String>>(0).ok()? {
            out += &format!("\"device_fingerprint\":{},", s(&fp));
        }
        out += &format!(
            "\"push_enabled\":{},\"push_sound\":{},\"stop_push_when_desktop_online\":{},",
            r.try_get::<_, bool>(1).ok()?,
            s(&r.try_get::<_, String>(2).ok()?),
            r.try_get::<_, bool>(3).ok()?
        );
        for (index, key) in [(4, "dnd_start"), (5, "dnd_end")] {
            if let Some(t) = r.try_get::<_, Option<String>>(index).ok()? {
                out += &format!("\"{key}\":{},", s(&t));
            }
        }
        out += &format!(
            "\"dnd_days\":{},\"mail_notifications\":{},\"calendar_reminders\":{},\"task_reminders\":{},\"read_receipt_policy\":{},\"chat_notifications\":{}}}",
            r.try_get::<_, i32>(6).ok()?,
            s(&r.try_get::<_, String>(7).ok()?),
            r.try_get::<_, bool>(8).ok()?,
            r.try_get::<_, bool>(9).ok()?,
            s(&r.try_get::<_, String>(10).ok()?),
            s(&r.try_get::<_, String>(11).ok()?)
        );
        Some(out)
    };
    let items = super::render_rows(&rows, render)?;
    Ok(done(format!("{{\"preferences\":[{}]}}", items)))
}

#[derive(Default)]
pub struct NotificationPut {
    pub fingerprint: Option<String>,
    pub push_enabled: bool,
    pub push_sound: String,
    pub stop_push_when_desktop_online: bool,
    pub dnd_start: Option<String>,
    pub dnd_end: Option<String>,
    pub dnd_days: i64,
    pub mail_notifications: String,
    pub calendar_reminders: bool,
    pub task_reminders: bool,
    pub read_receipt_policy: String,
    pub chat_notifications: String,
}

fn notification_payload(b: &NotificationPut) -> String {
    serde_json::json!([
        "notification.put",
        b.fingerprint,
        b.push_enabled,
        b.push_sound,
        b.stop_push_when_desktop_online,
        b.dnd_start,
        b.dnd_end,
        b.dnd_days,
        b.mail_notifications,
        b.calendar_reminders,
        b.task_reminders,
        b.read_receipt_policy,
        b.chat_notifications,
    ])
    .to_string()
}

pub async fn notification_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    b: &NotificationPut,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &notification_payload(b));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::NOTIFICATION_PUT,
            &[
                &uid,
                &b.fingerprint,
                &b.push_enabled,
                &b.push_sound,
                &b.stop_push_when_desktop_online,
                &b.dnd_start,
                &b.dnd_end,
                &b.dnd_days,
                &b.mail_notifications,
                &b.calendar_reminders,
                &b.task_reminders,
                &b.read_receipt_policy,
                &b.chat_notifications,
            ],
            |rows| {
                if rows.len() == 1 {
                    Ok(())
                } else {
                    Err(invalid())
                }
            },
        )
        .await
}

pub fn saved_body() -> String {
    done("{\"status\":\"saved\"}".into())
}

// ---- VIP senders ----

pub async fn vip_get(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::VIP_GET, &[&uid])
        .await?;
    let raw: String = rows
        .first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(invalid)?;
    let list: Vec<String> = serde_json::from_str(&raw).map_err(|_| invalid())?;
    Ok(done(format!(
        "{{\"senders\":[{}]}}",
        list.iter().map(|t| s(t)).collect::<Vec<_>>().join(",")
    )))
}

pub async fn vip_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    email: &str,
    vip: bool,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &format!("vip.put:{email}:{vip}"));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::VIP_PUT,
            &[&uid, &email, &vip],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

// ---- automatic replies ----

pub async fn primary_mailbox(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<Option<i64>, StatementFailure> {
    let uid = user.user().get();
    factory
        .run_user_read_contract(user, &crate::sql::PRIMARY_MAILBOX, &[&uid])
        .await?
        .first()
        .map(|r| r.try_get(0).map_err(|_| invalid()))
        .transpose()
}

pub const VACATION_DEFAULT: &str = "{\"enabled\":false,\"subject\":\"\",\"body_internal\":\"\",\"body_internal_html\":\"\",\"body_external\":\"\",\"body_external_html\":\"\",\"start_date\":null,\"end_date\":null,\"external_audience\":\"all\"}";

fn opt_text(value: Option<String>) -> String {
    value.map_or("null".into(), |t| s(&t))
}

/// `GET /user/automatic-replies` (mailbox-scoped under Wave A `FORCE RLS` on `vacation_settings`).
pub async fn vacation_get(
    factory: &TxFactory,
    cap: &ReadCapability,
) -> Result<String, StatementFailure> {
    let mb = cap.mailbox().get();
    let rows = factory
        .run_mailbox_read_contract(cap, &crate::sql::VACATION_GET, &[&mb])
        .await?;
    let Some(r) = rows.first() else {
        return Ok(done(VACATION_DEFAULT.into()));
    };
    let Some(enabled) = r.try_get::<_, Option<bool>>(0).map_err(|_| invalid())? else {
        // `get_vacation()` returns a composite `vacation_settings` row; when no row exists,
        // PostgreSQL yields a single all-NULL row, which resolves to the default response (#235).
        return Ok(done(VACATION_DEFAULT.into()));
    };
    let text = |i| r.try_get::<_, Option<String>>(i).map_err(|_| invalid());
    let subject = text(1)?.unwrap_or_default();
    let body = text(2)?.unwrap_or_default();
    let audience = text(8)?.unwrap_or_else(|| "all".into());
    Ok(done(format!(
        "{{\"enabled\":{enabled},\"subject\":{},\"body_internal\":{},\"body_internal_html\":{},\"body_external\":{},\"body_external_html\":{},\"start_date\":{},\"end_date\":{},\"external_audience\":{}}}",
        s(&subject),
        s(&body),
        s(&text(3)?.unwrap_or_default()),
        s(&text(4)?.unwrap_or_default()),
        s(&text(5)?.unwrap_or_default()),
        opt_text(text(6)?),
        opt_text(text(7)?),
        s(&audience)
    )))
}

pub struct VacationPut {
    pub enabled: bool,
    pub subject: String,
    pub body_internal: String,
    pub body_internal_html: String,
    pub body_external: String,
    pub body_external_html: String,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub external_audience: String,
}

pub fn valid_external_audience(v: &str) -> bool {
    matches!(v, "all" | "contacts" | "none")
}

fn vacation_payload(b: &VacationPut) -> String {
    serde_json::json!([
        "vacation.put",
        b.enabled,
        b.subject,
        b.body_internal,
        b.body_internal_html,
        b.body_external,
        b.body_external_html,
        b.start_date,
        b.end_date,
        b.external_audience,
    ])
    .to_string()
}

/// Save automatic replies under the primary mailbox capability.
pub async fn vacation_put(
    factory: &TxFactory,
    cap: &MutateCapability,
    b: &VacationPut,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let mb = cap.mailbox().get();
    let env = mailbox_envelope(cap, operation, &vacation_payload(b));
    factory
        .run_mailbox_write_contract_pipelined(
            cap,
            &env,
            deadline(),
            &crate::sql::VACATION_PUT,
            &[
                &mb,
                &b.enabled,
                &b.subject,
                &b.body_internal,
                &b.body_internal_html,
                &b.body_external,
                &b.body_external_html,
                &b.start_date,
                &b.end_date,
                &b.external_audience,
            ],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

// ---- approval delegation ----

pub const DELEGATION_DEFAULT: &str = "{\"enabled\":false,\"delegate_user_id\":0,\"delegate_name\":\"\",\"delegate_email\":\"\",\"starts_at\":null,\"ends_at\":null}";

pub fn parse_delegation_get(rows: &[Row]) -> Result<String, StatementFailure> {
    let Some(r) = rows.first() else {
        return Ok(done(DELEGATION_DEFAULT.into()));
    };
    let bad = |_| invalid();
    let id: i64 = r.try_get(0).map_err(bad)?;
    let name: String = r.try_get(1).map_err(bad)?;
    let email: String = r.try_get(2).map_err(bad)?;
    let starts: Option<String> = r.try_get(3).map_err(bad)?;
    let ends: Option<String> = r.try_get(4).map_err(bad)?;
    Ok(done(format!(
        "{{\"enabled\":true,\"delegate_user_id\":{id},\"delegate_name\":{},\"delegate_email\":{},\"starts_at\":{},\"ends_at\":{}}}",
        s(&name),
        s(&email),
        opt_text(starts),
        opt_text(ends)
    )))
}

pub async fn delegation_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    delegate: Option<i64>,
    starts: &Option<String>,
    ends: &Option<String>,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(
        user,
        operation,
        &format!("delegation.put:{delegate:?}:{starts:?}:{ends:?}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::DELEGATION_PUT,
            &[&uid, &delegate, starts, ends],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_payload_binds_delivery_and_receipt_choices() {
        let prefs = || NotificationPut {
            mail_notifications: "all".into(),
            read_receipt_policy: "always".into(),
            chat_notifications: "all".into(),
            ..NotificationPut::default()
        };
        let original = notification_payload(&prefs());
        let edits: [fn(&mut NotificationPut); 6] = [
            |b| b.stop_push_when_desktop_online = true,
            |b| b.mail_notifications = "none".into(),
            |b| b.calendar_reminders = true,
            |b| b.task_reminders = true,
            |b| b.read_receipt_policy = "never".into(),
            |b| b.chat_notifications = "mentions".into(),
        ];
        for edit in edits {
            let mut changed = prefs();
            edit(&mut changed);
            assert_ne!(notification_payload(&changed), original);
        }
    }

    #[test]
    fn vacation_payload_binds_each_reply_body() {
        let prefs = || VacationPut {
            enabled: true,
            subject: "Away".into(),
            body_internal: "Internal".into(),
            body_internal_html: "<p>Internal</p>".into(),
            body_external: "External".into(),
            body_external_html: "<p>External</p>".into(),
            start_date: None,
            end_date: None,
            external_audience: "all".into(),
        };
        let original = vacation_payload(&prefs());
        let edits: [fn(&mut VacationPut); 4] = [
            |b| b.body_internal.push('!'),
            |b| b.body_internal_html.push('!'),
            |b| b.body_external.push('!'),
            |b| b.body_external_html.push('!'),
        ];
        for edit in edits {
            let mut changed = prefs();
            edit(&mut changed);
            assert_ne!(vacation_payload(&changed), original);
        }
    }
}
