//! LDAP/AD admin route bodies (`admin.LDAPHandler`): config preparation, health,
//! preview and result documents. HTTP translation and worker-only config writes stay
//! in the gateway adapter.
use super::{is_secret_key, PreviewRow, SyncResult};
use crate::sql;
use serde_json::{json, Map, Value};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_config_secret::ConfigSecretCodec;
use setjoin_pg::StatementFailure;
use std::sync::Arc;

pub const REDACTED: &str = "[ENCRYPTED]";
pub const BIND_PASSWORD_REQUIRED: &str =
    "Supply a new bind password when changing the directory destination.";

/// The two directory families sharing the config write.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ldap,
    Ad,
}

impl Kind {
    fn bind_keys(self) -> (&'static str, [&'static str; 2]) {
        match self {
            Kind::Ldap => (
                "ldap_sync_password_enc",
                ["ldap_sync_host", "ldap_sync_port"],
            ),
            Kind::Ad => (
                "ad_sync_password_enc",
                ["ad_sync_ldap_host", "ad_sync_domain"],
            ),
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Kind::Ldap => "ldap_sync_",
            Kind::Ad => "ad_sync_",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Kind::Ldap => "LDAP sync config",
            Kind::Ad => "AD sync config",
        }
    }
}

/// Go `validatePrefixedStringConfig(req, "ldap_sync_")`.
pub fn validate_config(raw: &Map<String, Value>) -> bool {
    validate_prefixed(raw, Kind::Ldap)
}

/// Go `validatePrefixedStringConfig(req, "ad_sync_" or "ldap_sync_")`.
pub fn validate_prefixed(raw: &Map<String, Value>, kind: Kind) -> bool {
    if raw.len() > 64 {
        return false;
    }
    raw.iter().all(|(key, value)| {
        key.starts_with(kind.prefix())
            && key.len() <= 128
            && !key.contains('\0')
            && matches!(value, Value::String(text) if text.len() <= 64 << 10 && !text.contains('\0'))
    })
}

/// Encrypted/marshalled config batch ready for `sql::CONFIG_UPSERT_BATCH_ENCRYPTED`.
#[derive(Debug, Clone)]
pub struct PreparedConfig {
    pub keys: Vec<String>,
    pub texts: Vec<String>,
    pub flags: Vec<bool>,
    pub description: &'static str,
}

/// A preserved password must stay paired with its stored destination.
fn preserve_bind_destination(
    kind: Kind,
    values: &Map<String, Value>,
    stored: &Map<String, Value>,
) -> Result<bool, String> {
    let (password, destination) = kind.bind_keys();
    let supplied = values.get(password).and_then(Value::as_str);
    if supplied.is_some_and(|value| !value.is_empty() && value != REDACTED) {
        return Ok(false);
    }
    if !stored.contains_key(password) {
        if supplied == Some(REDACTED) {
            return Err(format!("cannot preserve absent config secret {password:?}"));
        }
        return Ok(false);
    }
    if destination.iter().any(|&key| {
        values
            .get(key)
            .is_some_and(|value| stored.get(key) != Some(value))
    }) {
        return Err(BIND_PASSWORD_REQUIRED.into());
    }
    Ok(true)
}

/// Seal secrets (or verify preserved redacted secrets via `AdminReadTx`) and prepare
/// arrays for the worker-only `rust_system_config_upsert_batch_encrypted` reducer.
pub async fn prepare_config(
    codec: Option<Arc<ConfigSecretCodec>>,
    kind: Kind,
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    values: &Map<String, Value>,
) -> Result<PreparedConfig, String> {
    let (mut keys, mut texts, mut flags) = (vec![], vec![], vec![]);
    let mut ordered: Vec<(&String, &Value)> = values.iter().collect();
    let (password, destination) = kind.bind_keys();
    if destination.iter().any(|&key| values.contains_key(key)) {
        // Read both destination fields and password presence from the same snapshot.
        let contract = match kind {
            Kind::Ldap => &sql::CONFIG_LDAP,
            Kind::Ad => &sql::CONFIG_AD,
        };
        let rows = factory
            .run_admin_read_contract(admin, contract, &[])
            .await
            .map_err(|e| e.message)?;
        let mut stored = Map::new();
        for row in rows {
            let key: String = row.try_get(0).map_err(|_| crate::invalid().message)?;
            if key == password {
                stored.insert(key, Value::String(REDACTED.into()));
            } else if destination.contains(&key.as_str()) {
                let raw: String = row.try_get(1).map_err(|_| crate::invalid().message)?;
                stored.insert(key, serde_json::from_str(&raw).map_err(|e| e.to_string())?);
            }
        }
        if preserve_bind_destination(kind, values, &stored)? {
            // Do not replay an unchanged destination over a concurrent credential rotation.
            ordered.retain(|(key, value)| {
                let redacted = key.as_str() == password && value.as_str() == Some(REDACTED);
                !redacted && !destination.contains(&key.as_str())
            });
        }
    }
    ordered.sort_by(|a, b| a.0.cmp(b.0));
    for (key, value) in ordered {
        let marshalled = serde_json::to_string(value).map_err(|e| e.to_string())?;
        if is_secret_key(key) {
            if value.as_str() == Some(REDACTED) {
                let present = factory
                    .run_admin_read_contract(admin, &sql::CONFIG_KEY_EXISTS, &[key])
                    .await
                    .map_err(|e| e.message)?;
                if present.is_empty() {
                    return Err(format!("cannot preserve absent config secret {key:?}"));
                }
                continue;
            }
            let codec = codec
                .as_ref()
                .ok_or_else(|| format!("encrypt config secret {key:?}: codec is not configured"))?;
            let sealed = codec
                .encrypt(key, marshalled.as_bytes())
                .map_err(|e| e.to_string())?;
            texts.push(String::from_utf8(sealed).map_err(|e| e.to_string())?);
            flags.push(true);
        } else {
            texts.push(marshalled);
            flags.push(false);
        }
        keys.push(key.clone());
    }
    Ok(PreparedConfig {
        keys,
        texts,
        flags,
        description: kind.description(),
    })
}

/// Validate LDAP runtime settings BEFORE persisting them to `system_config` (#179)
/// so an invalid filter, boolean flag, or subject attribute returns 400 with zero
/// rows written instead of saving broken config and failing 500 on reload.
pub fn validate_ldap_settings(raw: &Map<String, Value>) -> Result<(), &'static str> {
    if let Some(val) = raw.get("ldap_sync_enabled").and_then(Value::as_str) {
        if !val.is_empty() && super::parse_bool(val).is_none() {
            return Err("LDAP sync enabled flag is invalid");
        }
    }
    if let Some(val) = raw.get("ldap_sync_tls").and_then(Value::as_str) {
        if !val.is_empty() && super::parse_bool(val).is_none() {
            return Err("LDAP sync TLS mode is invalid");
        }
    }
    if let Some(val) = raw.get("ldap_sync_user_filter").and_then(Value::as_str) {
        if super::admit_filter(val).is_err() {
            return Err("invalid LDAP user filter");
        }
    }
    if let Some(val) = raw
        .get("ldap_sync_subject_attribute")
        .and_then(Value::as_str)
    {
        if !val.is_empty() && !super::valid_attribute_name(val) {
            return Err("invalid LDAP subject attribute");
        }
    }
    Ok(())
}

/// Go `ldapConnErrorMessage` (with distinct search failure classification, #179).
pub fn conn_error_message(class: Option<super::ConnClass>) -> &'static str {
    match class {
        Some(super::ConnClass::BindAuth) => "Bind failed. Check the bind DN and password.",
        Some(super::ConnClass::Search) => {
            "Directory search failed. Check the base DN and user filter."
        }
        Some(super::ConnClass::Network) => {
            "Could not reach the directory server. Check the host, port, and network path."
        }
        None => "Could not connect to directory server. Check the server address and try again.",
    }
}

pub fn dry_run_json(checked: i64) -> String {
    format!("{{\"checked\":{checked}}}\n")
}

pub fn preview_json(total: usize, rows: &[PreviewRow]) -> String {
    let rows_json = if rows.is_empty() {
        Value::Null
    } else {
        Value::Array(
            rows.iter()
                .map(|r| {
                    let mut o = Map::new();
                    o.insert("email".into(), json!(r.email));
                    o.insert("displayName".into(), json!(r.display_name));
                    o.insert("action".into(), json!(r.action));
                    if !r.reason.is_empty() {
                        o.insert("reason".into(), json!(r.reason));
                    }
                    Value::Object(o)
                })
                .collect(),
        )
    };
    format!(
        "{{\"total\":{total},\"rows\":{}}}",
        serde_json::to_string(&rows_json).unwrap_or_else(|_| "null".into())
    ) + "\n"
}

pub fn sync_json(result: &SyncResult) -> String {
    result.json()
}

/// Return the last completed synchronization and the current conflict count.
/// No log entry is distinct from a failed query or unreadable row.
pub async fn health_for(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    configured: bool,
    source: &str,
) -> Result<String, StatementFailure> {
    let mut status = "unknown";
    let mut last: Option<String> = None;
    let mut numbers = [0i32; 6];
    let mut pending = 0i64;
    if configured {
        let history = factory
            .run_admin_read_contract(admin, &sql::HEALTH_LAST_SYNC, &[&source])
            .await?;
        if let Some(row) = history.first() {
            last = Some(row.try_get(0).map_err(|_| crate::invalid())?);
            for (i, n) in numbers.iter_mut().enumerate() {
                *n = row.try_get(i + 1).map_err(|_| crate::invalid())?;
            }
            status = if numbers[5] > 0 { "error" } else { "healthy" };
        }
        let conflicts = factory
            .run_admin_read_contract(admin, &sql::HEALTH_PENDING_CONFLICTS, &[&source])
            .await?;
        pending = conflicts
            .first()
            .ok_or_else(crate::invalid)?
            .try_get(0)
            .map_err(|_| crate::invalid())?;
    }
    let [checked, created, updated, disabled, skipped, errors] = numbers;
    Ok(json!({"lastSync":last,"status":status,"checked":checked,"created":created,"updated":updated,
        "disabled":disabled,"skipped":skipped,"errors":errors,"pendingConflicts":pending}).to_string()+"\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_destination_changes_require_a_replacement_password() {
        for (kind, key, old, new) in [
            (Kind::Ldap, "ldap_sync_host", "a.test", "b.test"),
            (Kind::Ldap, "ldap_sync_port", "636", "1636"),
            (Kind::Ad, "ad_sync_ldap_host", "a.test", ""),
            (Kind::Ad, "ad_sync_domain", "a.test", "b.test"),
        ] {
            let password = match kind {
                Kind::Ldap => "ldap_sync_password_enc",
                Kind::Ad => "ad_sync_password_enc",
            };
            let mut stored = Map::new();
            stored.insert(password.into(), json!(REDACTED));
            stored.insert(key.into(), json!(old));
            let mut update = Map::new();
            update.insert(key.into(), json!(new));
            for supplied in [None, Some(REDACTED), Some("")] {
                if let Some(value) = supplied {
                    update.insert(password.into(), json!(value));
                }
                assert_eq!(
                    preserve_bind_destination(kind, &update, &stored),
                    Err(BIND_PASSWORD_REQUIRED.into()),
                    "{key}"
                );
            }
            update.insert(password.into(), json!("replacement"));
            assert_eq!(preserve_bind_destination(kind, &update, &stored), Ok(false));
        }
    }

    #[test]
    fn bind_destination_allows_unchanged_fields_and_initial_setup() {
        let check = |update: &Map<String, Value>, stored: &Map<String, Value>| {
            preserve_bind_destination(Kind::Ldap, update, stored)
        };
        let mut update = Map::new();
        update.insert("ldap_sync_host".into(), json!("directory.test"));
        let mut stored = Map::new();
        assert_eq!(check(&update, &stored), Ok(false));
        stored.insert("ldap_sync_password_enc".into(), json!(REDACTED));
        assert_eq!(check(&update, &stored), Err(BIND_PASSWORD_REQUIRED.into()));
        stored.extend(update.clone());
        assert_eq!(check(&update, &stored), Ok(true));
        update.insert("ldap_sync_password_enc".into(), json!(REDACTED));
        assert_eq!(check(&update, &stored), Ok(true));
        stored.remove("ldap_sync_password_enc");
        assert!(check(&update, &stored).is_err());
    }
}
