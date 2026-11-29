//! AD worker state (`admin.ADHandler.ReloadConfig`, `ad.SyncWorker`) and the
//! `ad-sync` loop.
//!
//! Like the LDAP runtime nothing is cached: `reload` is Go's `ReloadConfig` run
//! on demand (per request and per tick). Whether AD sync is on is Go's resolved
//! `feature.ad_sync`, which `main.go` always pins to the environment value
//! `AD_SYNC_ENABLED` (the database toggle is never consulted), so the runtime
//! carries that boolean from the process environment.
use super::ldap_engine::Res;
use super::ldap_normalized::{sync_with, Connector, FetchError, Object};
use super::ldap_runtime::{load_env_codec, read_prefixed};
use super::log_warn_ad as log_warn;
use setjoin_config_secret::ConfigSecretCodec;
use setjoin_directory_sync::ad::client::{AdClient, AdUser, SrvResolver, SystemResolver};
pub use setjoin_directory_sync::ad::config::{
    decrypt_env_password, enabled_from_env, resolve_ad_config, EnvConfig,
};
use setjoin_directory_sync::ldap::{new_uuid, SyncResult};
use setjoin_pg::workers::WorkerDatabase;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

pub const SOURCE_KEY: &str = "legacy:ad";

/// The built worker: one configured directory (`ad.SyncWorker`).
#[derive(Clone)]
pub struct AdWorker {
    pub client: AdClient,
    pub db: WorkerDatabase,
    pub interval_min: i64,
    /// Lease owner for the pipeline; stable for the worker's life.
    pub instance: String,
    /// The identity source this worker feeds: `legacy:ad`, or a catalog key.
    pub source_key: String,
}

pub struct Loaded {
    pub worker: AdWorker,
}

pub struct AdRuntime {
    pub db: WorkerDatabase,
    codec: tokio::sync::OnceCell<Option<Arc<ConfigSecretCodec>>>,
    from_env: bool,
    enabled: bool,
    env: EnvConfig,
    resolver: Arc<dyn SrvResolver>,
    /// Wakes the periodic loop (config saved, toggle observed).
    pub wake: Notify,
    /// Completed loop iterations (a cycle ran or was skipped); tests poll it.
    pub cycles: std::sync::atomic::AtomicU64,
}

impl AdRuntime {
    /// Secrets keyed from the process environment, the system resolver, and the
    /// startup settings from `AD_SYNC_*`.
    pub fn from_env(db: WorkerDatabase) -> Self {
        Self {
            db,
            codec: tokio::sync::OnceCell::new(),
            from_env: true,
            enabled: enabled_from_env(),
            env: EnvConfig::from_env(),
            resolver: Arc::new(SystemResolver),
            wake: Notify::new(),
            cycles: Default::default(),
        }
    }

    pub fn with_parts(
        db: WorkerDatabase,
        codec: Option<Arc<ConfigSecretCodec>>,
        enabled: bool,
        env: EnvConfig,
        resolver: Arc<dyn SrvResolver>,
    ) -> Self {
        let cell = tokio::sync::OnceCell::new();
        let _ = cell.set(codec);
        Self {
            db,
            codec: cell,
            from_env: false,
            enabled,
            env,
            resolver,
            wake: Notify::new(),
            cycles: Default::default(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub async fn codec(&self) -> Option<Arc<ConfigSecretCodec>> {
        self.codec
            .get_or_init(|| async {
                if !self.from_env {
                    return None;
                }
                load_env_codec(&self.db).await
            })
            .await
            .clone()
    }

    /// Go `ReloadConfig`: `Ok(None)` is "no worker".
    pub async fn reload(&self) -> Res<Option<Loaded>> {
        if !self.enabled {
            return Ok(None);
        }
        let codec = self.codec().await;
        // `read_prefixed` escapes SQL LIKE wildcards so literal `_` does not over-match (#159, #183).
        let db_values = read_prefixed(&self.db, &codec, "ad_sync_").await?;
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
        Ok(Some(Loaded {
            worker: AdWorker {
                client,
                db: self.db.clone(),
                interval_min: cfg.interval_min,
                instance: new_uuid(),
                source_key: SOURCE_KEY.to_owned(),
            },
        }))
    }

    /// The periodic loop (`SyncWorker.Run` under the `ad-sync` controller): an
    /// immediate cycle, then one per configured interval; a saved configuration
    /// or toggle event restarts it. An absent worker only waits.
    pub async fn run_until(&self, shutdown: impl std::future::Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            let wait = match self.reload().await {
                Ok(Some(Loaded { worker })) => {
                    if let Err(e) = worker.sync().await {
                        log_warn(&format!("AD sync cycle failed: {e}"));
                    }
                    Duration::from_secs(worker.interval_min.max(1) as u64 * 60)
                }
                Ok(None) => Duration::from_secs(60),
                Err(e) => {
                    log_warn(&format!("stored AD config could not be activated: {e}"));
                    Duration::from_secs(60)
                }
            };
            self.cycles
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::select! {
                _ = &mut shutdown => return,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

impl AdWorker {
    /// Go `SyncNow`: one cycle through the identity-source pipeline.
    pub async fn sync(&self) -> Res<SyncResult> {
        sync_with(
            &AdConnector(self),
            &self.db,
            &self.instance,
            &self.source_key,
        )
        .await
    }

    /// Go `DryRun`: bind and read the whole user set, zero database writes.
    pub async fn dry_run(&self) -> Res<i64> {
        let (users, _) = self.read(0).await.map_err(|e| e.message)?;
        Ok(users.len() as i64)
    }

    async fn read(&self, cursor: i64) -> Result<(Vec<AdUser>, i64), FetchError> {
        let (mut ldap, endpoint) = self
            .client
            .connect()
            .await
            .map_err(|e| FetchError::unreachable(e.to_string()))?;
        endpoint
            .bind(&mut ldap)
            .await
            .map_err(FetchError::from_client)?;
        let found = self
            .client
            .search_users(&mut ldap, cursor)
            .await
            .map_err(|e| FetchError::search(e.to_string()));
        let _ = ldap.unbind().await;
        found
    }
}

/// `ad.normalizedConnector`: usn cursor, no preflight, duplicate GUIDs rejected before batch begin (#183).
pub struct AdConnector<'a>(pub &'a AdWorker);

impl Connector for AdConnector<'_> {
    fn label(&self) -> &'static str {
        "AD"
    }
    fn forbid_duplicates(&self) -> bool {
        true
    }
    fn decode_cursor(&self, committed: &str) -> Res<String> {
        if committed.is_empty() {
            return Ok("0".into());
        }
        let value: serde_json::Value =
            serde_json::from_str(committed).map_err(|e| e.to_string())?;
        // Go decodes into `struct{USN string}`: a non-string `usn` is an error.
        let object = value
            .as_object()
            .ok_or("json: cannot unmarshal into Go value of type struct")?;
        match object.iter().find(|(k, _)| k.eq_ignore_ascii_case("usn")) {
            None => Ok("0".into()),
            Some((_, serde_json::Value::Null)) => Ok("0".into()),
            Some((_, serde_json::Value::String(text))) if text.is_empty() => Ok("0".into()),
            Some((_, serde_json::Value::String(text))) => text
                .parse::<i64>()
                .map(|n| n.to_string())
                .map_err(|e| format!("decode AD committed uSNChanged: {e}")),
            Some(_) => Err("json: cannot unmarshal into Go struct field of type string".into()),
        }
    }
    fn encode_cursor(&self, state: &str) -> String {
        serde_json::json!({"usn": state}).to_string()
    }
    async fn fetch(&self, before: &str) -> Result<(Vec<Object>, String), FetchError> {
        let cursor: i64 = before
            .parse()
            .map_err(|_| FetchError::other("AD cursor is invalid".to_owned()))?;
        let (users, max_usn) = self.0.read(cursor).await?;
        let after = max_usn.max(cursor);
        let objects = users
            .iter()
            .map(|u| Object {
                subject: u.object_guid.clone(),
                relation_key: setjoin_directory_sync::ldap::client::normalize_dn(&u.dn),
                manager_relation_key: setjoin_directory_sync::ldap::client::normalize_dn(
                    &u.manager_dn,
                ),
                manager_subject: u.manager_subject.clone(),
                email: u.email.clone(),
                display_name: u.display_name.clone(),
                first_name: u.first_name.clone(),
                last_name: u.last_name.clone(),
                job_title: u.title.clone(),
                phone: u.phone.clone(),
                department: u.department.clone(),
                upn: u.upn.clone(),
                disabled: u.disabled,
                tombstone: false,
                cursor_value: u.usn_changed.to_string(),
            })
            .collect();
        Ok((objects, after.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_config_secret::{
        is_config_secret_envelope, ConfigSecretCodec, ConfigSecretKeyring, CryptoProfile,
    };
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
    fn decrypt_env_password_decrypts_ek01_and_fails_closed_without_codec_183() {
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
        // Missing codec fails closed instead of binding with ciphertext.
        assert!(decrypt_env_password(&sealed, None).is_err());
        // Tampered envelope fails closed.
        let tampered = sealed.replacen("\"ciphertext\":\"", "\"ciphertext\":\"AA", 1);
        assert!(decrypt_env_password(&tampered, Some(&codec)).is_err());
        // Plaintext env value passes through for local dev.
        assert_eq!(
            decrypt_env_password("plain-dev-pw", None).expect("plain"),
            "plain-dev-pw"
        );
    }

    #[test]
    fn ad_connector_forbids_duplicate_guids_183() {
        let client = AdClient::configured(&setjoin_directory_sync::ad::client::ClientConfig {
            host: "127.0.0.1".into(),
            port: 636,
            transport: "ldaps".into(),
            base_dn: "DC=ad,DC=test".into(),
            bind_dn: String::new(),
            password: String::new(),
            subject_attribute: "objectGUID".into(),
            user_filter: String::new(),
        })
        .expect("client");
        let worker = AdWorker {
            client,
            db: WorkerDatabase::new("postgres://localhost/mailserver_test").expect("db"),
            interval_min: 15,
            instance: "00000000-0000-0000-0000-000000000001".into(),
            source_key: SOURCE_KEY.into(),
        };
        assert!(AdConnector(&worker).forbid_duplicates());
    }
}
