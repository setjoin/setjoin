//! Slice `settings` (#306): `/settings/*` routes.
use super::{deadline, done, first_i64, invalid, s, user_envelope};
use serde_json::{value::RawValue, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};
use std::collections::BTreeMap;

pub fn ok_body() -> String {
    done("{\"status\":\"ok\"}".into())
}

// ---- GET/PUT /settings/imap ----

/// An absent row means default preferences. Read and decoding failures
/// must reach the caller instead of being confused with that case.
pub async fn imap_get(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::IMAP_GET, &[&uid])
        .await?;
    let (all, subscribed, ids, separator) = match rows.as_slice() {
        [] => (false, true, vec![], String::from("/")),
        [row] => (
            row.try_get::<_, bool>(0).map_err(|_| invalid())?,
            row.try_get::<_, bool>(1).map_err(|_| invalid())?,
            row.try_get::<_, Vec<i64>>(2).map_err(|_| invalid())?,
            row.try_get::<_, String>(3).map_err(|_| invalid())?,
        ),
        _ => return Err(invalid()),
    };
    Ok(setjoin_http_wire::json_line(&serde_json::json!({
        "exposeAll":all,"exposedTagIds":ids,"folderSeparator":separator,"showSubscribedOnly":subscribed
    })))
}

/// Unset and null fields bind as SQL NULL to preserve existing values.
#[derive(Default)]
pub struct ImapPut {
    pub expose_all: Option<bool>,
    pub show_subscribed_only: Option<bool>,
    pub exposed_tag_ids: Option<Vec<i64>>,
    pub folder_separator: Option<String>,
}

pub async fn imap_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    body: &ImapPut,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let payload = format!(
        "imap:{:?}:{:?}:{:?}:{:?}",
        body.expose_all, body.show_subscribed_only, body.exposed_tag_ids, body.folder_separator
    );
    let env = user_envelope(user, operation, &payload);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::IMAP_PUT,
            &[
                &uid,
                &body.expose_all,
                &body.show_subscribed_only,
                &body.exposed_tag_ids,
                &body.folder_separator,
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

// ---- users.view_prefs ----

// The view document is open to client extensions. Keep their JSONB text
// intact even for integers and decimals outside the lossless f64 range.
async fn prefs_map(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<BTreeMap<String, Box<RawValue>>, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::VIEW_PREFS_GET, &[&uid])
        .await?;
    let text: Option<String> = rows
        .first()
        .ok_or_else(invalid)?
        .try_get(0)
        .map_err(|_| invalid())?;
    // SQL NULL, JSON null and past non-object values use the defaults.
    match text {
        Some(doc) if doc.trim_start().starts_with('{') => {
            serde_json::from_str(&doc).map_err(|_| invalid())
        }
        _ => Ok(BTreeMap::new()),
    }
}

fn default_prefs() -> BTreeMap<String, Value> {
    [
        ("defaultView", Value::from("conversation")),
        ("readingPane", Value::from("right")),
        ("senderImages", Value::from(true)),
        ("extSenderWarning", Value::from(true)),
        ("smartMute", Value::from(false)),
        ("undoSendDelay", Value::from(5)),
        ("offlineWindow", Value::from("30d")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

pub async fn view_get(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let mut merged = prefs_map(factory, user).await?;
    for (key, value) in default_prefs() {
        if let std::collections::btree_map::Entry::Vacant(entry) = merged.entry(key) {
            entry.insert(serde_json::value::to_raw_value(&value).map_err(|_| invalid())?);
        }
    }
    serde_json::to_string(&merged)
        .map(done)
        .map_err(|_| invalid())
}

pub fn valid_offline_window(value: &str) -> bool {
    matches!(value, "7d" | "30d" | "90d" | "180d" | "365d" | "all")
}

fn view_payload(prefs: &str) -> String {
    format!("view.put:{prefs}")
}

/// Store the validated preferences document in the actor's row.
pub async fn view_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    prefs: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &view_payload(prefs));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::VIEW_PREFS_PUT,
            &[&uid, &prefs],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

// ---- undo-send ----

// PostgreSQL renders JSONB numbers in decimal notation. Keep the
// integer part exact, including at either signed boundary. A value below
// i64::MIN is outside the accepted range even if truncation would fit.
fn undo_delay_int(text: &str) -> i64 {
    let (integer, fraction) = text.split_once('.').unwrap_or((text, ""));
    match integer.parse::<i64>() {
        Ok(i64::MIN) if fraction.bytes().any(|b| b != b'0') => 5,
        Ok(delay) => delay,
        Err(_) => 5,
    }
}

pub async fn undo_get(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let map = prefs_map(factory, user).await?;
    let delay = map
        .get("undoSendDelay")
        .map_or(5, |raw| undo_delay_int(raw.get()));
    Ok(done(format!("{{\"undoSendDelay\":{delay}}}")))
}

pub fn clamp_delay(requested: i64) -> i64 {
    requested.clamp(5, 30)
}

pub async fn undo_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    delay: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &format!("undo:{delay}"));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::UNDO_DELAY_PUT,
            &[&uid, &delay],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

pub fn undo_body(delay: i64) -> String {
    done(format!("{{\"undoSendDelay\":{delay}}}"))
}

// ---- newsletter bundles ----

pub async fn newsletter_get(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let map = prefs_map(factory, user).await?;
    let bundle = map
        .get("bundleNewsletters")
        .and_then(|raw| serde_json::from_str::<bool>(raw.get()).ok())
        .unwrap_or(true);
    let optouts = map
        .get("newsletterOptouts")
        .and_then(|raw| serde_json::from_str::<Vec<Option<String>>>(raw.get()).ok())
        .unwrap_or_default();
    Ok(done(format!(
        "{{\"bundleNewsletters\":{bundle},\"optedOutLists\":[{}]}}",
        optouts
            .iter()
            .map(|t| s(t.as_deref().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join(",")
    )))
}

fn newsletter_payload(patch: &str) -> String {
    format!("newsletter.put:{patch}")
}

pub async fn newsletter_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    patch: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &newsletter_payload(patch));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::NEWSLETTER_PUT,
            &[&uid, &patch],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

// ---- signatures ----

pub async fn signature_list(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::SIGNATURE_LIST, &[&uid])
        .await?;
    let render = |r: &Row| -> Option<String> {
        Some(format!(
            "{{\"id\":{},\"alias_email\":{},\"signature_html\":{},\"signature_text\":{},\"is_default\":{},\"default_for\":{},\"created_at\":{},\"updated_at\":{}}}",
            r.try_get::<_, i64>(0).ok()?,
            s(&r.try_get::<_, String>(1).ok()?),
            s(&r.try_get::<_, String>(2).ok()?),
            s(&r.try_get::<_, String>(3).ok()?),
            r.try_get::<_, bool>(4).ok()?,
            s(&r.try_get::<_, String>(5).ok()?),
            s(&r.try_get::<_, String>(6).ok()?),
            s(&r.try_get::<_, String>(7).ok()?),
        ))
    };
    let items = super::render_rows(&rows, render)?;
    Ok(done(format!("[{}]", items)))
}

pub async fn signature_others(
    factory: &TxFactory,
    user: &UserPrincipal,
    alias: &str,
) -> Result<i64, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::SIGNATURE_OTHERS, &[&uid, &alias])
        .await?;
    first_i64(&rows)
}

pub const MAX_SIGNATURES: i64 = 100;

fn signature_payload(
    alias: &str,
    html: &str,
    text: &str,
    is_default: bool,
    default_for: &str,
) -> String {
    serde_json::json!(["signature.put", alias, html, text, is_default, default_for]).to_string()
}

#[allow(clippy::too_many_arguments)]
pub async fn signature_put(
    factory: &TxFactory,
    user: &UserPrincipal,
    alias: &str,
    html: &str,
    text: &str,
    is_default: bool,
    default_for: &str,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(
        user,
        operation,
        &signature_payload(alias, html, text, is_default, default_for),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::SIGNATURE_PUT,
            &[&uid, &alias, &html, &text, &is_default, &default_for],
            |rows| first_i64(&rows).map(|id| id >= 0),
        )
        .await
}

pub async fn signature_delete(
    factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &format!("signature.delete:{id}"));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::SIGNATURE_DELETE,
            &[&uid, &id],
            |rows| first_i64(&rows).map(|n| n > 0),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::{newsletter_payload, signature_payload, undo_delay_int, view_payload};

    #[test]
    fn view_replacement_and_newsletter_merge_bind_distinct_commands() {
        let document = r#"{"bundleNewsletters":false}"#;
        assert_ne!(view_payload(document), newsletter_payload(document));
        assert_ne!(view_payload(document), view_payload("{}"));
        assert_ne!(newsletter_payload(document), newsletter_payload("{}"));
    }

    #[test]
    fn signature_payload_distinguishes_html_and_text_edits() {
        let payload = |html: &str, text: &str| {
            signature_payload("team@example.invalid", html, text, false, "none")
        };
        let original = payload("a:b", "c");
        assert_ne!(original, payload("a", "c"));
        assert_ne!(original, payload("a:b", "b:c"));
        assert_ne!(original, payload("a", "b:c"));
    }

    #[test]
    fn undo_delay_int_defaults_non_finite_and_out_of_range() {
        assert_eq!(undo_delay_int("12.0"), 12);
        assert_eq!(undo_delay_int("9223372036854775807.1"), i64::MAX);
        assert_eq!(undo_delay_int("-9223372036854775808.0"), i64::MIN);
        assert_eq!(undo_delay_int("-9223372036854775808.1"), 5);
        assert_eq!(undo_delay_int("7.9"), 7);
        assert_eq!(undo_delay_int("-3.0"), -3);
        assert_eq!(undo_delay_int("1e300"), 5);
        assert_eq!(undo_delay_int("-1e300"), 5);
        assert_eq!(undo_delay_int("NaN"), 5);
        assert_eq!(undo_delay_int("Infinity"), 5);
        assert_eq!(undo_delay_int("-Infinity"), 5);
    }
}
