//! Active Directory connections and the scheduled sync loop.
//!
//! Each request or scheduled tick reloads configuration. Process-level
//! `AD_SYNC_ENABLED` controls this feature independently of runtime toggles.
use super::ldap_engine::Res;
use super::ldap_normalized::{sync_with, Connector, FetchError, Object};
use super::ldap_runtime::{load_env_codec, read_prefixed};
use super::log_warn_ad as log_warn;
use setjoin_config_secret::ConfigSecretCodec;
use setjoin_directory_sync::ad::client::{AdClient, AdUser, SrvResolver, SystemResolver};
pub use setjoin_directory_sync::ad::config::{
    decrypt_env_password, enabled_from_env, resolve_ad_config, EnvConfig,
};
use setjoin_directory_sync::ad::AdCheckpoint;
use setjoin_directory_sync::ldap::{new_uuid, SyncResult};
use setjoin_pg::WorkerPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

pub const SOURCE_KEY: &str = "legacy:ad";

/// The built worker: one configured directory (`ad.SyncWorker`).
#[derive(Clone)]
pub struct AdWorker {
    pub client: AdClient,
    pub db: WorkerPool,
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
    pub db: WorkerPool,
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
    pub fn from_env(db: WorkerPool) -> Self {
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
        db: WorkerPool,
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

    /// Return no worker when the service is disabled or unconfigured.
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
            let loaded = tokio::select! {
                biased;
                _ = &mut shutdown => return,
                result = self.reload() => result,
            };
            let wait = match loaded {
                Ok(Some(Loaded { worker })) => match super::sync_interval(worker.interval_min) {
                    Ok(interval) => {
                        if let Err(e) = worker.sync().await {
                            log_warn(&format!("AD sync cycle failed: {e}"));
                        }
                        interval
                    }
                    Err(e) => {
                        log_warn(&e);
                        Duration::from_secs(60)
                    }
                },
                Ok(None) => Duration::from_secs(60),
                Err(e) => {
                    log_warn(&format!("stored AD config could not be activated: {e}"));
                    Duration::from_secs(60)
                }
            };
            self.cycles
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::select! {
                biased;
                _ = &mut shutdown => return,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

impl AdWorker {
    /// Run one cycle through the identity-source pipeline.
    pub async fn sync(&self) -> Res<SyncResult> {
        sync_with(
            &AdConnector(self),
            &self.db,
            &self.instance,
            &self.source_key,
        )
        .await
    }

    /// Read the directory without writing to the database.
    pub async fn dry_run(&self) -> Res<i64> {
        let (users, _) = self.read(None).await.map_err(|e| e.message)?;
        Ok(users.len() as i64)
    }

    async fn read(
        &self,
        previous: Option<AdCheckpoint>,
    ) -> Result<(Vec<AdUser>, AdCheckpoint), FetchError> {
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
            .search_users_with_checkpoint(&mut ldap, previous)
            .await
            .map_err(|e| FetchError::search(e.to_string()));
        let _ = ldap.unbind().await;
        found
    }
}

/// Reject duplicate GUIDs before staging. Keep the controller identity with its USN.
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
            return Ok(r#"{"usn":"0"}"#.into());
        }
        // Intermediate chunks must retain the original checkpoint until the last page.
        AdCheckpoint::decode(committed).map_err(|e| e.to_string())?;
        Ok(committed.to_owned())
    }
    fn encode_cursor(&self, state: &str) -> String {
        state.to_owned()
    }
    async fn fetch(&self, before: &str) -> Result<(Vec<Object>, String), FetchError> {
        let previous =
            AdCheckpoint::decode(before).map_err(|e| FetchError::other(e.to_string()))?;
        let (users, after) = self.0.read(previous).await?;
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
        Ok((objects, after.encode()))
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

    fn test_worker() -> AdWorker {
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
        AdWorker {
            client,
            db: WorkerPool::from_dsn("postgres://localhost/mailserver_test", 1).expect("db"),
            interval_min: 15,
            instance: "00000000-0000-0000-0000-000000000001".into(),
            source_key: SOURCE_KEY.into(),
        }
    }

    #[test]
    fn ad_connector_forbids_duplicate_guids_183() {
        let worker = test_worker();
        assert!(AdConnector(&worker).forbid_duplicates());
    }

    #[test]
    fn ad_connector_preserves_the_checkpoint_between_chunks() {
        let worker = test_worker();
        let connector = AdConnector(&worker);
        assert_eq!(connector.decode_cursor("").unwrap(), r#"{"usn":"0"}"#);
        for saved in [
            r#"{"usn":"900"}"#,
            r#"{"usn":"900","invocationId":"00112233-4455-6677-8899-aabbccddeeff"}"#,
        ] {
            let state = connector.decode_cursor(saved).unwrap();
            assert_eq!(connector.encode_cursor(&state), saved);
        }
        assert!(connector
            .decode_cursor(r#"{"usn":"900","invocationId":null}"#)
            .is_err());
    }
}
