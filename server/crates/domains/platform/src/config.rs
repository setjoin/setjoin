//! Platform slice `system-features`, group `config`: `system_config` list, read, write and
//! export (`/admin/system/config*`).
use super::{command, deadline, done, envelope, invalid, s, sql};
use serde_json::Value;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, StatementFailure};

/// Go's `redactedConfigValue`.
pub const REDACTED: &str = "[ENCRYPTED]";

/// Go's `allowedConfigKeys`: the keys the admin API may write.
pub const WRITABLE: [&str; 17] = [
    "identity_source",
    "deleted_items_purge_days",
    "spam_purge_days",
    "smtp_retry_max",
    "greylist_duration",
    "max_message_bytes",
    "dkim_selector",
    "vacation_default_subject",
    "password_min_length",
    "password_require_uppercase",
    "password_require_lowercase",
    "password_require_digit",
    "password_require_special",
    "mfa_enforcement_mode",
    "worm_retention_days",
    "worm_mode",
    "worm_legal_hold_enabled",
];

/// Redact named credentials and keys ending in `_enc`.
pub fn is_secret_key(key: &str) -> bool {
    key == "assist.api_key" || key.ends_with("_enc")
}

/// Boolean keys admit the JSON strings `1|true|0|false` in any case
/// and JSON booleans; every other writable key is unconstrained.
pub fn valid_value(key: &str, raw: &str) -> bool {
    if key != "worm_legal_hold_enabled" {
        return true;
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::String(text)) => {
            matches!(text.to_lowercase().as_str(), "1" | "true" | "0" | "false")
        }
        Ok(Value::Bool(_)) => true,
        _ => false,
    }
}

/// Values come from a jsonb column. Preserve PostgreSQL decimal precision
/// and never round a large integer through a floating-point conversion.
fn shown(key: &str, text: &str, encrypted: bool) -> String {
    if encrypted || is_secret_key(key) {
        return s(REDACTED);
    }
    let raw = compact(text);
    if raw.is_empty() {
        "null".into()
    } else {
        raw
    }
}

pub async fn list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    prefix: &str,
) -> Result<String, StatementFailure> {
    let rows = if prefix.is_empty() {
        factory
            .run_admin_read_contract(admin, &sql::CONFIG_LIST_ALL, &[])
            .await?
    } else {
        let like = format!("{prefix}%");
        factory
            .run_admin_read_contract(admin, &sql::CONFIG_LIST_PREFIX, &[&like])
            .await?
    };
    let mut out = Vec::new();
    for row in &rows {
        let (Ok(key), Ok(value), Ok(encrypted)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, String>(1),
            row.try_get::<_, bool>(2),
        ) else {
            return Err(invalid());
        };
        out.push(format!(
            "{{\"encrypted\":{encrypted},\"key\":{},\"value\":{}}}",
            s(&key),
            shown(&key, &value, encrypted)
        ));
    }
    Ok(done(format!("[{}]", out.join(","))))
}

/// `GET /admin/system/config/{key}`: `None` is a 404.
pub async fn get(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    key: &str,
) -> Result<Option<String>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::CONFIG_GET, &[&key])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let value: String = row.try_get(0).map_err(|_| invalid())?;
    let encrypted: bool = row.try_get(1).map_err(|_| invalid())?;
    Ok(Some(done(format!(
        "{{\"encrypted\":{encrypted},\"key\":{},\"value\":{}}}",
        s(key),
        shown(key, &value, encrypted)
    ))))
}

/// `PUT /admin/system/config/{key}` after the edge validation.
pub async fn set(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    key: &str,
    value: &str,
    encrypted: bool,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{key}:{value:?}:{encrypted}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CONFIG_SET,
            &[&key, &value, &encrypted],
            Some(command("config_set")),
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

/// Whitespace outside strings removed: `json.Marshal` of a `RawMessage` compacts it.
pub fn compact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut in_string, mut escaped) = (false, false);
    for c in text.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            out.push(c);
        } else if !c.is_ascii_whitespace() {
            out.push(c);
        }
    }
    out
}

/// `GET /admin/system/config/export`: every row, secrets redacted, values verbatim.
pub async fn export(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::CONFIG_EXPORT, &[])
        .await?;
    let mut out = Vec::new();
    for row in &rows {
        let (Ok(key), Ok(value), Ok(encrypted), Ok(description)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, String>(1),
            row.try_get::<_, bool>(2),
            row.try_get::<_, String>(3),
        ) else {
            return Err(invalid());
        };
        let value = if encrypted || is_secret_key(&key) {
            s(REDACTED)
        } else {
            compact(&value)
        };
        out.push(format!(
            "{{\"description\":{},\"key\":{},\"value\":{value}}}",
            s(&description),
            s(&key)
        ));
    }
    Ok(done(format!("[{}]", out.join(","))))
}

/// One element of `POST /admin/system/config/import`.
pub async fn import_item(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    key: &str,
    value: &str,
    description: Option<&str>,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{key}:{value}:{description:?}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CONFIG_IMPORT_ITEM,
            &[&key, &value, &description],
            Some(command("config_import_item")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_preserves_unrepresentable_jsonb_numbers_226() {
        assert_eq!(shown("normal", "42", false), "42");
        assert_eq!(
            shown("integer", "18446744073709551615", false),
            "18446744073709551615"
        );
        assert_eq!(shown("secret_enc", "42", false), "\"[ENCRYPTED]\"");
        assert_eq!(shown("secret", "42", true), "\"[ENCRYPTED]\"");
        // PostgreSQL jsonb allows arbitrary-precision decimals like 1e400 that overflow f64.
        assert_eq!(shown("big_num", " 1e400 ", false), "1e400");
        assert_eq!(shown("empty", "   ", false), "null");
    }
}
