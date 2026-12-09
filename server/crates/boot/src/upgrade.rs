//! Organization-config startup upgrade, preserving Go's two transaction cuts.
use setjoin_config_secret::{is_config_secret_envelope, keyring_from_lookup, ConfigSecretCodec};
use setjoin_pg::AppPool;

pub(crate) async fn run(db: &AppPool, generated_db_key: Option<&str>) -> Result<usize, String> {
    let deployment = db
        .run_public_read_pipelined(
            "SELECT value #>> '{}' FROM system_config WHERE key='identity.deployment_id'",
            &[],
        )
        .await
        .map_err(|e| e.message)?;
    let deployment = deployment
        .first()
        .ok_or("identity deployment ID missing")?
        .get::<_, Option<String>>(0)
        .unwrap_or_default();
    let keyring = keyring_from_lookup(&deployment, |name| {
        std::env::var(name)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| {
                (name == "DB_ENCRYPTION_KEY")
                    .then_some(generated_db_key)
                    .flatten()
                    .map(str::to_owned)
            })
    })
    .map_err(|e| e.to_string())?;
    let codec = ConfigSecretCodec::new(keyring).map_err(|e| e.to_string())?;
    let connectors = batch(db, &codec, false).await?;
    let named = batch(db, &codec, true).await?;
    Ok(connectors + named)
}
async fn batch(db: &AppPool, codec: &ConfigSecretCodec, named: bool) -> Result<usize, String> {
    db.upgrade_boot_secrets(named, |candidates| {
        let candidates = candidates
            .into_iter()
            .filter(|row| {
                let key = row.get::<_, String>(0);
                named || key.starts_with("ad_sync_") || key.starts_with("ldap_sync_")
            })
            .collect::<Vec<_>>();
        // Validate the whole candidate set before generating any replacement.
        for row in &candidates {
            let key = row.get::<_, String>(0);
            let value = row.get::<_, String>(1);
            if is_config_secret_envelope(value.as_bytes()) {
                codec
                    .decrypt(&key, value.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
        }
        let mut changes = Vec::new();
        let mut upgraded = 0;
        for row in candidates {
            let key = row.get::<_, String>(0);
            let value = row.get::<_, String>(1);
            if is_config_secret_envelope(value.as_bytes()) {
                if !row.get::<_, bool>(2) {
                    changes.push(serde_json::json!({"key":key,"replace":false}));
                }
            } else {
                let encrypted = codec
                    .encrypt(&key, value.as_bytes())
                    .map_err(|e| e.to_string())?;
                let value: serde_json::Value =
                    serde_json::from_slice(&encrypted).map_err(|e| e.to_string())?;
                changes.push(serde_json::json!({"key":key,"value":value,"replace":true}));
                upgraded += 1;
            }
        }
        let changes = if changes.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&changes).map_err(|e| e.to_string())?)
        };
        Ok((upgraded, changes))
    })
    .await
}
