//! Production federation composition for incoming and outgoing connections.
use crate::{
    db::{FedDb, WorkerPool},
    log::Logger,
    reap::Reaper,
    service::{Config, Service},
    trust::Identity,
};
use setjoin_pg::workers::DirectListener;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub const SERVICE_NAME: &str = "federation-service";

fn value(get: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key).filter(|s| !s.is_empty())
}
fn listed(get: &dyn Fn(&str) -> Option<String>, key: &str, name: &str) -> bool {
    get(key)
        .unwrap_or_default()
        .split(',')
        .any(|s| s.trim() == name)
}
fn database(get: &dyn Fn(&str) -> Option<String>) -> Result<setjoin_pg::WorkerPool, String> {
    setjoin_pg::WorkerPool::from_dsn(
        value(get, "DB_WORKER_DSN").as_deref().unwrap_or_default(),
        8,
    )
    .map_err(|e| format!("federation database: {}", e.0))
}

/// The reaper stays independent of all peering configuration and product toggles.
pub fn reaper_from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Reaper>, String> {
    if !listed(get, "RUST_WORKERS_ON", crate::reap::NAME) {
        return Ok(None);
    }
    Ok(Some(Reaper::new(Arc::new(WorkerPool::new(database(get)?)))))
}

pub struct Runtime {
    pub service: Arc<Service>,
    listener: TcpListener,
    db: Arc<dyn FedDb>,
    direct: String,
    flags: Arc<AtomicBool>,
}
impl Runtime {
    /// The peer service needs an inherited federation socket and complete static settings.
    pub fn prepare(
        listener: Option<TcpListener>,
        get: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, String> {
        let domain = value(get, "FEDERATION_LOCAL_DOMAIN")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let (Some(cert), Some(key)) = (value(get, "FEDERATION_CERT"), value(get, "FEDERATION_KEY"))
        else {
            return Ok(None);
        };
        if domain.is_empty() {
            return Ok(None);
        }
        let Some(listener) = listener else {
            Logger::stderr().error(
                "federation: activated socket named federation missing — service not started",
            );
            return Ok(None);
        };
        let db: Arc<dyn FedDb> = Arc::new(WorkerPool::new(database(get)?));
        let direct = value(get, "DB_DIRECT_DSN")
            .ok_or("DB_DIRECT_DSN is required for federation notifications")?;
        let identity = match Identity::load(&cert, &key) {
            Ok(identity) => identity,
            Err(error) => {
                // A bad leaf pair disables federation while the rest of the host runs.
                eprintln!("federation: load leaf cert/key failed — service not started: {error}");
                return Ok(None);
            }
        };
        let flags = Arc::new(AtomicBool::new(false));
        let mut cfg = Config::new(&domain);
        cfg.direct_dsn = Some(direct.clone());
        cfg.listen_addr = listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .to_string();
        let service = Service::new(cfg, db.clone(), flags.clone(), identity, Logger::stderr())
            .ok_or("federation domain is empty")?;
        Ok(Some(Self {
            service,
            listener,
            db,
            direct,
            flags,
        }))
    }
    pub async fn run(self, ctx: CancellationToken) {
        // Start with feature.federation OFF. A notification outage must not
        // hold startup hostage; only a post-LISTEN read can open admission.
        let cache = tokio::spawn(feature_cache(
            self.db,
            self.direct,
            self.flags,
            self.service.clone(),
            ctx.clone(),
        ));
        self.service
            .run_with_listener(ctx.clone(), self.listener)
            .await;
        ctx.cancel();
        let _ = cache.await;
    }
}

async fn refresh(db: &dyn FedDb, flags: &AtomicBool) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let enabled = db
            .query(
                "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.federation'),false)",
                &[],
            )
            .await
            .ok()
            .and_then(|rows| rows.first()?.try_get::<_, bool>(0).ok());
        flags.store(enabled.unwrap_or(false), Ordering::Relaxed);
        if enabled.is_some() {
            return;
        }
        // The next configuration change may never come. Keep LISTEN active while retrying.
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
async fn feature_cache(
    db: Arc<dyn FedDb>,
    direct: String,
    flags: Arc<AtomicBool>,
    service: Arc<Service>,
    ctx: CancellationToken,
) {
    let mut first_snapshot = true;
    let mut backoff = Duration::from_secs(1);
    loop {
        let connection = tokio::select! {biased; _=ctx.cancelled()=>return, result=DirectListener::connect(&direct,"config_changed")=>result};
        if let Ok(mut listener) = connection {
            backoff = Duration::from_secs(1);
            // LISTEN first, then read: no startup/reconnect invalidation window.
            tokio::select! {biased; _=ctx.cancelled()=>return, _=refresh(db.as_ref(),&flags)=>{}}
            if first_snapshot {
                // Previously startup waited for this read before its first
                // reconcile. Keep prompt initial dialing when it arrives late.
                service.wake();
                first_snapshot = false;
            }
            loop {
                let message = tokio::select! {biased; _=ctx.cancelled()=>return, message=listener.recv()=>message};
                if message.is_none() {
                    break;
                }
                // Every payload is a reload hint, never trusted toggle state.
                tokio::select! {biased; _=ctx.cancelled()=>return, _=tokio::time::sleep(Duration::from_millis(50))=>{}}
                tokio::select! {biased; _=ctx.cancelled()=>return, _=refresh(db.as_ref(),&flags)=>{}}
            }
        } else if let Err(error) = connection {
            Logger::stderr().warn(format!(
                "federation: subscribe config_changed failed error={error} retry_in={}s",
                backoff.as_secs()
            ));
        }
        // Keep the last snapshot through a lost notification connection.
        // Only a failed authoritative reload invalidates it.
        tokio::select! {biased; _=ctx.cancelled()=>return, _=tokio::time::sleep(backoff)=>{}}
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::BoxFut;
    use tokio::sync::Notify;

    struct FailedRead(Notify);

    impl FedDb for FailedRead {
        fn query<'a>(
            &'a self,
            _sql: &'a str,
            _params: &'a [setjoin_pg::Param<'a>],
        ) -> BoxFut<'a, Result<Vec<setjoin_pg::Row>, String>> {
            Box::pin(async {
                self.0.notify_one();
                Err("snapshot unavailable".into())
            })
        }
    }

    #[tokio::test]
    async fn failed_snapshot_closes_admission_and_retries_without_notification() {
        let db = FailedRead(Notify::new());
        let flags = AtomicBool::new(true);
        let started = tokio::time::Instant::now();
        tokio::select! {
            _ = refresh(&db, &flags) => panic!("failed read completed the snapshot"),
            _ = async {
                db.0.notified().await;
                assert!(!flags.load(Ordering::Relaxed));
                db.0.notified().await;
                assert!(started.elapsed() >= Duration::from_secs(1));
                assert!(!flags.load(Ordering::Relaxed));
            } => {}
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("snapshot retry stalled"),
        }
    }
}
