//! Worker state and configuration (`admin.LDAPHandler.ReloadConfig`, the
//! `ldapsync.SyncWorker.Run` loop and `identitysource.Controller`).
//!
//! The configured worker is derived from `system_config` on demand, so a write
//! that Go still handles is seen by the next request or tick; `reload` is Go's
//! `ReloadConfig` and fails the same way (the worker is then absent).
use super::ldap_engine::{Res, Worker};
use super::{log_warn_ldap as log_warn, query_rw};
use setjoin_config_secret::ConfigSecretCodec;
pub(crate) use setjoin_directory_sync::ad::config::{decode_prefixed_rows, escape_like_prefix};
use setjoin_directory_sync::ldap::{admit_filter, atoi_lenient, new_uuid, parse_bool, LdapClient};
use setjoin_pg::WorkerPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

pub const SOURCE_KEY: &str = "legacy:ldap";

/// The identity-connector secret codec keyed from the process environment and
/// `identity.deployment_id` (Go builds it at startup; Rust on first use).
pub async fn load_env_codec(db: &WorkerPool) -> Option<Arc<ConfigSecretCodec>> {
    let rows = query_rw(
        db,
        "SELECT value #>> '{}' FROM system_config WHERE key = 'identity.deployment_id'",
        &[],
    )
    .await
    .ok()?;
    let deployment: String = rows.first()?.get::<_, Option<String>>(0)?;
    let keyring = setjoin_config_secret::keyring_from_env(&deployment)
        .map_err(|e| log_warn(&format!("identity connector secret keyring: {e}")))
        .ok()?;
    ConfigSecretCodec::new(keyring)
        .map_err(|e| log_warn(&format!("identity connector secret codec: {e}")))
        .ok()
        .map(Arc::new)
}

/// Read every JSON-string `system_config` row whose key starts with literal `prefix`
/// (escaping `_` and `%` with `ESCAPE '\'` so `ad_sync_` / `ldap_sync_` never over-match,
/// #159, #183), opening secrets with `codec`. `None` means no rows at all.
pub(crate) async fn read_prefixed(
    db: &WorkerPool,
    codec: &Option<Arc<ConfigSecretCodec>>,
    prefix: &str,
) -> Res<Option<std::collections::HashMap<String, String>>> {
    let pattern = escape_like_prefix(prefix);
    let rows = query_rw(
        db,
        "SELECT key, value::text, encrypted FROM system_config WHERE key LIKE $1 ESCAPE '\\' ORDER BY key",
        &[(&pattern, setjoin_pg::Type::TEXT)],
    )
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let raw: Vec<(String, String, bool)> = rows
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    decode_prefixed_rows(&raw, codec.as_deref()).map(Some)
}

pub struct Loaded {
    pub worker: Worker,
    pub enabled: bool,
}

pub struct LdapRuntime {
    pub db: WorkerPool,
    codec: tokio::sync::OnceCell<Option<Arc<ConfigSecretCodec>>>,
    from_env: bool,
    /// Wakes the periodic loop (config saved, manual restart).
    pub wake: Notify,
    /// Completed loop iterations (a cycle ran or was skipped); tests poll it.
    pub cycles: std::sync::atomic::AtomicU64,
}

impl LdapRuntime {
    /// Secrets keyed from the process environment and `identity.deployment_id`,
    /// resolved on first use (Go builds the codec at startup).
    pub fn from_env(db: WorkerPool) -> Self {
        Self {
            db,
            codec: tokio::sync::OnceCell::new(),
            from_env: true,
            wake: Notify::new(),
            cycles: Default::default(),
        }
    }

    pub fn with_codec(db: WorkerPool, codec: Option<Arc<ConfigSecretCodec>>) -> Self {
        let cell = tokio::sync::OnceCell::new();
        let _ = cell.set(codec);
        Self {
            db,
            codec: cell,
            from_env: false,
            wake: Notify::new(),
            cycles: Default::default(),
        }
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

    /// Go `ReloadConfig`: `Ok(None)` is "no worker" (no rows or no host).
    pub async fn reload(&self) -> Res<Option<Loaded>> {
        let codec = self.codec().await;
        let Some(cfg) = read_prefixed(&self.db, &codec, "ldap_sync_").await? else {
            return Ok(None);
        };
        let get = |k: &str| cfg.get(k).cloned().unwrap_or_default();
        let enabled = match get("ldap_sync_enabled").as_str() {
            "" => false,
            raw => parse_bool(raw).ok_or("LDAP sync enabled flag is invalid")?,
        };
        let host = get("ldap_sync_host");
        if host.is_empty() {
            return Ok(None);
        }
        let mut port = atoi_lenient(&get("ldap_sync_port"));
        if port <= 0 {
            port = 636;
        }
        let mut interval = atoi_lenient(&get("ldap_sync_interval_min"));
        if interval <= 0 {
            interval = 15;
        }
        let use_tls = match get("ldap_sync_tls").as_str() {
            "" => true,
            raw => parse_bool(raw).ok_or("LDAP sync TLS mode is invalid")?,
        };
        let mut client = LdapClient::new(
            &host,
            port,
            use_tls,
            &get("ldap_sync_bind_dn"),
            &get("ldap_sync_password_enc"),
            &get("ldap_sync_base_dn"),
        );
        client.set_subject_attribute(&get("ldap_sync_subject_attribute"))?;
        let filter = get("ldap_sync_user_filter");
        admit_filter(&filter)?;
        let normalized = !client.subject_attribute().is_empty();
        Ok(Some(Loaded {
            enabled,
            worker: Worker {
                client,
                db: self.db.clone(),
                interval_min: interval,
                filter,
                source_key: normalized.then(|| SOURCE_KEY.to_owned()),
                instance: new_uuid(),
                enabled,
            },
        }))
    }

    /// The periodic loop (`SyncWorker.Run` under the `ldap-sync` controller):
    /// an immediate cycle, then one per configured interval; a saved
    /// configuration restarts it. A disabled or absent worker only waits.
    pub async fn run_until(&self, shutdown: impl std::future::Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            let loaded = tokio::select! {
                biased;
                _ = &mut shutdown => return,
                result = self.reload() => result,
            };
            let wait = match loaded {
                Ok(Some(Loaded {
                    worker,
                    enabled: true,
                })) => match super::sync_interval(worker.interval_min) {
                    Ok(interval) => {
                        if let Err(e) = worker.sync().await {
                            log_warn(&format!("LDAP sync cycle failed: {e}"));
                        }
                        interval
                    }
                    Err(e) => {
                        log_warn(&e);
                        Duration::from_secs(60)
                    }
                },
                Ok(_) => Duration::from_secs(60),
                Err(e) => {
                    log_warn(&format!("stored LDAP config could not be activated: {e}"));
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

#[cfg(test)]
mod tests {
    use super::escape_like_prefix;

    #[test]
    fn escape_like_prefix_escapes_wildcards_183() {
        assert_eq!(escape_like_prefix("ad_sync_"), r"ad\_sync\_%");
        assert_eq!(escape_like_prefix("ldap_sync_"), r"ldap\_sync\_%");
        assert_eq!(escape_like_prefix(r"a%b_c\d"), r"a\%b\_c\\d%");
    }
}
