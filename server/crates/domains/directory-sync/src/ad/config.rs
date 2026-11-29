//! Shared AD/LDAP configuration loading, secret decryption, and AD password
//! write-back seam (#301).
//!
//! Shared by `setjoin-gateway` (`AdRuntime`/`LdapRuntime`) and `setjoin-auth`
//! (`AuthServer` post-commit `PUT /auth/password` write-back) so both binaries
//! execute one fail-closed config/decryption path.
use crate::ad::client::{AdClient, SrvResolver, SystemResolver};
use crate::ldap::{atoi_lenient, is_secret_key};
use crate::sql;
use serde_json::Value;
use setjoin_config_secret::{is_config_secret_envelope, ConfigSecretCodec};
use setjoin_pg::{AuthDb, Type};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// `AD_SYNC_*` settings used as env fallback when no `ad_sync_%` rows exist in
/// `system_config` (Go `NewADHandler`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvConfig {
    pub domain: String,
    pub bind_dn: String,
    pub password_enc: String,
    pub ldap_host: String,
    pub interval_min: i64,
}

impl EnvConfig {
    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).unwrap_or_default();
        let interval = atoi_lenient(&get("AD_SYNC_INTERVAL_MIN"));
        Self {
            domain: get("AD_SYNC_DOMAIN"),
            bind_dn: get("AD_SYNC_BIND_DN"),
            password_enc: get("AD_SYNC_PASSWORD_ENC"),
            ldap_host: get("AD_SYNC_LDAP_HOST"),
            interval_min: if interval == 0 { 15 } else { interval },
        }
    }
}

/// Go `strconv.ParseBool` for `AD_SYNC_ENABLED`.
pub fn enabled_from_env() -> bool {
    matches!(
        std::env::var("AD_SYNC_ENABLED").as_deref(),
        Ok("1" | "t" | "T" | "true" | "TRUE" | "True")
    )
}

/// Escape SQL `LIKE` wildcards (`\`, `%`, `_`) so `prefix` matches literally (#159, #183).
pub fn escape_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 4);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

/// Decrypt an env `AD_SYNC_PASSWORD_ENC` value when it holds a sealed `EK01`
/// config-secret envelope (#183). Fails closed if sealed and the codec is absent
/// or decryption fails so ciphertext is never sent as an LDAP bind password;
/// unsealed plaintext env values pass through for local/dev configs.
pub fn decrypt_env_password(
    raw: &str,
    codec: Option<&ConfigSecretCodec>,
) -> Result<String, String> {
    if raw.is_empty() || !is_config_secret_envelope(raw.as_bytes()) {
        return Ok(raw.to_owned());
    }
    let codec = codec.ok_or_else(|| {
        "decrypt env AD_SYNC_PASSWORD_ENC: config secret codec is not configured".to_owned()
    })?;
    let plain = String::from_utf8(
        codec
            .decrypt("ad_sync_password_enc", raw.as_bytes())
            .map_err(|e| format!("decrypt env AD_SYNC_PASSWORD_ENC: {e}"))?,
    )
    .map_err(|e| format!("decrypt env AD_SYNC_PASSWORD_ENC: {e}"))?;
    if let Ok(Value::String(text)) = serde_json::from_str::<Value>(&plain) {
        Ok(text)
    } else {
        Ok(plain)
    }
}

/// Decode `(key, value::text, encrypted)` rows read from `system_config`,
/// failing closed if any encrypted or secret-named row lacks a valid `EK01`
/// envelope or codec.
pub fn decode_prefixed_rows(
    rows: &[(String, String, bool)],
    codec: Option<&ConfigSecretCodec>,
) -> Result<HashMap<String, String>, String> {
    let mut cfg = HashMap::new();
    for (key, raw_value, encrypted) in rows {
        let value = if *encrypted || is_secret_key(key) {
            let codec = codec
                .ok_or_else(|| format!("decrypt config secret {key:?}: codec is not configured"))?;
            if !is_config_secret_envelope(raw_value.as_bytes()) {
                return Err(format!(
                    "decrypt config secret {key:?}: legacy plaintext requires startup migration"
                ));
            }
            String::from_utf8(
                codec
                    .decrypt(key, raw_value.as_bytes())
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?
        } else {
            raw_value.clone()
        };
        if let Ok(Value::String(text)) = serde_json::from_str::<Value>(&value) {
            cfg.insert(key.clone(), text);
        }
    }
    Ok(cfg)
}

/// Resolved non-secret + decrypted AD connection parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAdConfig {
    pub domain: String,
    pub bind_dn: String,
    pub password: String,
    pub ldap_host: String,
    pub interval_min: i64,
}

/// Select AD connection parameters from `system_config` `ad_sync_%` rows,
/// falling back to startup `AD_SYNC_*` env settings when no rows exist.
/// Returns `Ok(None)` when AD domain is not configured.
pub fn resolve_ad_config(
    db_values: Option<&HashMap<String, String>>,
    env: &EnvConfig,
    codec: Option<&ConfigSecretCodec>,
) -> Result<Option<ResolvedAdConfig>, String> {
    match db_values {
        None => {
            if env.domain.is_empty() {
                return Ok(None);
            }
            let password = decrypt_env_password(&env.password_enc, codec)?;
            Ok(Some(ResolvedAdConfig {
                domain: env.domain.clone(),
                bind_dn: env.bind_dn.clone(),
                password,
                ldap_host: env.ldap_host.clone(),
                interval_min: if env.interval_min <= 0 {
                    15
                } else {
                    env.interval_min
                },
            }))
        }
        Some(values) => {
            let get = |k: &str| values.get(k).cloned().unwrap_or_default();
            let domain = get("ad_sync_domain");
            if domain.is_empty() {
                return Ok(None);
            }
            let mut interval = atoi_lenient(&get("ad_sync_interval_min"));
            if interval <= 0 {
                interval = 15;
            }
            Ok(Some(ResolvedAdConfig {
                domain,
                bind_dn: get("ad_sync_bind_dn"),
                password: get("ad_sync_password_enc"),
                ldap_host: get("ad_sync_ldap_host"),
                interval_min: interval,
            }))
        }
    }
}

/// Build the `EK01` config-secret codec from `identity.deployment_id` (via
/// `AuthDb` worker pool) and process environment keys.
pub async fn load_env_codec_from_auth_db(db: &AuthDb) -> Option<Arc<ConfigSecretCodec>> {
    let rows = db
        .read_contract(&sql::CONFIG_DEPLOYMENT_ID, &[])
        .await
        .ok()?;
    let deployment: String = rows.first()?.try_get::<_, Option<String>>(0).ok()??;
    let keyring = setjoin_config_secret::keyring_from_env(&deployment)
        .map_err(|e| eprintln!("setjoin-auth: ad-writeback secret keyring: {e}"))
        .ok()?;
    ConfigSecretCodec::new(keyring)
        .map_err(|e| eprintln!("setjoin-auth: ad-writeback secret codec: {e}"))
        .ok()
        .map(Arc::new)
}

/// Read `system_config` rows whose key starts with literal `prefix` via
/// `AuthDb` worker pool, decrypting sealed secret rows fail-closed.
pub async fn read_prefixed_auth_db(
    db: &AuthDb,
    codec: Option<&ConfigSecretCodec>,
    prefix: &str,
) -> Result<Option<HashMap<String, String>>, String> {
    let pattern = escape_like_prefix(prefix);
    let rows = db
        .read_contract(&sql::CONFIG_PREFIXED_WORKER, &[(&pattern, Type::TEXT)])
        .await
        .map_err(|e| e.message)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut raw = Vec::with_capacity(rows.len());
    for row in &rows {
        let key: String = row
            .try_get(0)
            .map_err(|_| "invalid system_config key".to_owned())?;
        let value: String = row
            .try_get(1)
            .map_err(|_| "invalid system_config value".to_owned())?;
        let encrypted: bool = row
            .try_get(2)
            .map_err(|_| "invalid system_config encrypted".to_owned())?;
        raw.push((key, value, encrypted));
    }
    decode_prefixed_rows(&raw, codec).map(Some)
}

/// Post-commit Active Directory password write-back seam consumed by
/// `setjoin-auth` / `setjoind` on `PUT /auth/password` (#301).
pub trait AdPasswordWriteback: Send + Sync {
    fn change_password<'a>(
        &'a self,
        guid: &'a str,
        old_password: &'a str,
        new_password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// On-demand AD password write-back connector (#301).
///
/// Mirrors `AdRuntime::reload`: nothing is cached across requests, so admin UI
/// `ad_sync_%` config updates in `system_config` take effect immediately without
/// restarting `setjoin-auth` or `setjoind`.
pub struct AdWriteback {
    db: AuthDb,
    codec: tokio::sync::OnceCell<Arc<ConfigSecretCodec>>,
    from_env: bool,
    env: EnvConfig,
    resolver: Arc<dyn SrvResolver>,
}

impl AdWriteback {
    /// Production constructor: lazily builds the `EK01` codec from
    /// `identity.deployment_id` + env keys and uses [`SystemResolver`].
    pub fn new(db: AuthDb, env: EnvConfig) -> Self {
        Self {
            db,
            codec: tokio::sync::OnceCell::new(),
            from_env: true,
            env,
            resolver: Arc::new(SystemResolver),
        }
    }

    /// Test/embedding constructor with explicit codec and SRV resolver.
    pub fn with_parts(
        db: AuthDb,
        codec: Option<Arc<ConfigSecretCodec>>,
        env: EnvConfig,
        resolver: Arc<dyn SrvResolver>,
    ) -> Self {
        let cell = tokio::sync::OnceCell::new();
        if let Some(c) = codec {
            let _ = cell.set(c);
        }
        Self {
            db,
            codec: cell,
            from_env: false,
            env,
            resolver,
        }
    }

    async fn codec(&self) -> Option<Arc<ConfigSecretCodec>> {
        if !self.from_env {
            return self.codec.get().cloned();
        }
        self.codec
            .get_or_try_init(|| async { load_env_codec_from_auth_db(&self.db).await.ok_or(()) })
            .await
            .ok()
            .cloned()
    }

    async fn resolve_client(&self) -> Result<Option<AdClient>, String> {
        let codec = self.codec().await;
        let db_values = read_prefixed_auth_db(&self.db, codec.as_deref(), "ad_sync_").await?;
        let Some(cfg) = resolve_ad_config(db_values.as_ref(), &self.env, codec.as_deref())? else {
            return Ok(None);
        };
        let client = AdClient::new(
            &cfg.domain,
            &cfg.bind_dn,
            &cfg.password,
            &cfg.ldap_host,
            self.resolver.as_ref(),
        )
        .await?;
        Ok(Some(client))
    }
}

impl AdPasswordWriteback for AdWriteback {
    fn change_password<'a>(
        &'a self,
        guid: &'a str,
        old_password: &'a str,
        new_password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let Some(client) = self.resolve_client().await? else {
                return Err("AD directory configuration is absent".into());
            };
            client
                .change_password(guid, old_password, new_password)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_config_secret::{ConfigSecretKeyring, CryptoProfile};
    use std::collections::BTreeMap;

    fn test_codec() -> ConfigSecretCodec {
        ConfigSecretCodec::new(ConfigSecretKeyring {
            deployment_id: "deployment-test".into(),
            active_version: 1,
            active_key: b"0123456789abcdef0123456789abcdef".to_vec(),
            active_profile: CryptoProfile::Standard,
            retiring_keys: BTreeMap::new(),
        })
        .expect("codec")
    }

    #[test]
    fn escape_like_prefix_escapes_wildcards() {
        assert_eq!(escape_like_prefix("ad_sync_"), r"ad\_sync\_%");
        assert_eq!(escape_like_prefix("ldap_sync_"), r"ldap\_sync\_%");
        assert_eq!(escape_like_prefix(r"a%b_c\d"), r"a\%b\_c\\d%");
    }

    #[test]
    fn decrypt_env_password_decrypts_ek01_and_fails_closed() {
        let codec = test_codec();
        let sealed = String::from_utf8(
            codec
                .encrypt("ad_sync_password_enc", br#""s3cr3t-bind-pw""#)
                .expect("seal"),
        )
        .expect("utf8");
        assert!(is_config_secret_envelope(sealed.as_bytes()));
        assert_eq!(
            decrypt_env_password(&sealed, Some(&codec)).expect("decrypt"),
            "s3cr3t-bind-pw"
        );
        assert!(decrypt_env_password(&sealed, None).is_err());
        let tampered = sealed.replacen("\"ciphertext\":\"", "\"ciphertext\":\"AA", 1);
        assert!(decrypt_env_password(&tampered, Some(&codec)).is_err());
        assert_eq!(
            decrypt_env_password("plain-dev-pw", None).expect("plain"),
            "plain-dev-pw"
        );
    }

    #[test]
    fn decode_prefixed_rows_decrypts_secrets_and_refuses_legacy_plaintext() {
        let codec = test_codec();
        let sealed = String::from_utf8(
            codec
                .encrypt("ad_sync_password_enc", br#""db-secret""#)
                .expect("seal"),
        )
        .expect("utf8");
        let rows = vec![
            ("ad_sync_domain".into(), "\"corp.test\"".into(), false),
            ("ad_sync_password_enc".into(), sealed.clone(), true),
        ];
        let decoded = decode_prefixed_rows(&rows, Some(&codec)).expect("decode");
        assert_eq!(decoded["ad_sync_domain"], "corp.test");
        assert_eq!(decoded["ad_sync_password_enc"], "db-secret");
        // Missing codec fails closed.
        assert!(decode_prefixed_rows(&rows, None).is_err());
        // Legacy plaintext in secret column fails closed.
        let legacy = vec![("ad_sync_password_enc".into(), "\"plain\"".into(), false)];
        assert!(decode_prefixed_rows(&legacy, Some(&codec)).is_err());
    }

    #[test]
    fn resolve_ad_config_prefers_db_and_falls_back_to_env() {
        let codec = test_codec();
        let env = EnvConfig {
            domain: "env.test".into(),
            bind_dn: "cn=env,dc=env,dc=test".into(),
            password_enc: "env-pass".into(),
            ldap_host: "dc1.env.test".into(),
            interval_min: 10,
        };
        let from_env = resolve_ad_config(None, &env, Some(&codec))
            .expect("env")
            .expect("some");
        assert_eq!(from_env.domain, "env.test");
        assert_eq!(from_env.password, "env-pass");
        assert_eq!(from_env.interval_min, 10);

        let mut db = HashMap::new();
        db.insert("ad_sync_domain".into(), "db.test".into());
        db.insert("ad_sync_bind_dn".into(), "cn=db,dc=db,dc=test".into());
        db.insert("ad_sync_password_enc".into(), "db-pass".into());
        let from_db = resolve_ad_config(Some(&db), &env, Some(&codec))
            .expect("db")
            .expect("some");
        assert_eq!(from_db.domain, "db.test");
        assert_eq!(from_db.password, "db-pass");
        assert_eq!(from_db.interval_min, 15);
    }
}
