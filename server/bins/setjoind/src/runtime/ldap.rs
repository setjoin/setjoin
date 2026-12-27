//! Inbound read-only GAL. Directory synchronization has its own worker runtime.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use setjoin_authz::{principals::TxFactory, session_denylist::SessionDenylist};
use setjoin_ldap::Server;
use setjoin_pg::{AppPool, ListenHub, ListenSubscription, WorkerPool};
use setjoin_threat::{registry::ProtocolSessionRegistry, Gate, ThreatGate};
use tokio::{net::TcpListener, sync::watch, time::timeout};
use tokio_rustls::rustls::ServerConfig;

pub(super) struct Config {
    address: SocketAddr,
    domain: String,
    max_connections: usize,
    tls: Arc<ServerConfig>,
}

pub(super) struct Runtime {
    server: Arc<Server>,
    listener: TcpListener,
    pool: AppPool,
    changes: ListenSubscription,
}

// Gate::enabled defaults unknown switches to on. Require an explicit database
// decision here, independently of the protocol's per-Bind policy check.
async fn enabled(pool: &AppPool) -> Result<bool, String> {
    let rows = timeout(
        Duration::from_secs(2),
        pool.run_public_read_pipelined(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.ldap_gal'",
            &[],
        ),
    )
    .await
    .map_err(|_| "feature.ldap_gal lookup timed out")?
    .map_err(|_| "feature.ldap_gal lookup failed")?;
    let [row] = rows.as_slice() else {
        return Err("feature.ldap_gal requires one feature toggle row".into());
    };
    row.try_get(0)
        .map_err(|_| "invalid feature.ldap_gal value".into())
}

pub(super) async fn configure(pool: Option<&AppPool>) -> Result<Option<Config>, String> {
    Config::load(|name| std::env::var_os(name), async {
        enabled(pool.ok_or("LDAP requires DB_DSN")?).await
    })
    .await
}

impl Config {
    async fn load(
        get: impl Fn(&str) -> Option<OsString>,
        switch: impl std::future::Future<Output = Result<bool, String>>,
    ) -> Result<Option<Self>, String> {
        let value = |name: &str| get(name).filter(|s| !s.is_empty());
        let plain = value("LDAP_ADDR");
        let implicit = value("LDAPS_ADDR");
        if (plain.is_none() && implicit.is_none()) || !switch.await? {
            return Ok(None);
        }
        // setjoin-ldap refuses STARTTLS even with a configured identity.
        if plain.is_some() {
            return Err("LDAP_ADDR cannot upgrade to TLS, use LDAPS_ADDR alone".into());
        }
        let address = implicit
            .and_then(|s| s.to_str()?.parse::<SocketAddr>().ok())
            .ok_or("LDAPS_ADDR requires an IP address and port")?;
        let domain = value("LDAP_DOMAIN")
            .and_then(|s| s.into_string().ok())
            .ok_or("LDAP_DOMAIN is required for LDAPS")?;
        if domain.len() > 253
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid LDAP_DOMAIN".into());
        }
        let max_connections = match value("LDAP_MAX_CONNS") {
            None => 100,
            Some(raw) => raw
                .to_str()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|n| (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(n))
                .ok_or("invalid LDAP_MAX_CONNS")?,
        };
        // Select a complete pair at one precedence level. Never fill in a
        // missing protocol key from a different TLS identity.
        let (cert, key) = [
            ("LDAP_TLS_CERT_FILE", "LDAP_TLS_KEY_FILE"),
            ("TLS_CERT_FILE", "TLS_KEY_FILE"),
            ("TLS_CERT", "TLS_KEY"),
        ]
        .into_iter()
        .map(|(cert, key)| (value(cert), value(key)))
        .find(|(cert, key)| cert.is_some() || key.is_some())
        .and_then(|(cert, key)| cert.zip(key))
        .ok_or("LDAPS requires a complete TLS certificate and key pair")?;
        let tls = setjoin_ldap::production_tls(cert.as_ref(), key.as_ref())
            .map_err(|_| "LDAPS TLS identity could not be loaded")?;
        Ok(Some(Self {
            address,
            domain,
            max_connections,
            tls,
        }))
    }

    pub(super) async fn start(
        self,
        tx: Option<&TxFactory>,
        worker: Option<&WorkerPool>,
        gate: Option<Arc<Gate>>,
        denylist: Option<&SessionDenylist>,
        hub: Option<&ListenHub>,
    ) -> Result<Option<Runtime>, String> {
        let tx = tx.ok_or("LDAPS requires the shared transaction factory")?;
        let worker = worker.ok_or("LDAPS requires DB_WORKER_DSN")?;
        let gate = gate.ok_or("LDAPS requires the shared threat gate")?;
        let denylist = denylist
            .filter(|list| list.loaded())
            .ok_or("LDAPS requires an initial session revocation snapshot")?;
        let hub = hub.ok_or("LDAPS requires the shared LISTEN hub")?;
        if !matches!(
            worker.verify_bypassrls().await.as_deref(),
            Ok("setjoin_worker")
        ) {
            return Err("LDAPS requires the verified setjoin_worker pool".into());
        }
        let changes = timeout(Duration::from_secs(5), async {
            hub.wait_connected().await?;
            hub.subscribe("config_changed").await
        })
        .await
        .map_err(|_| "LDAPS policy subscription timed out")?
        .map_err(|_| "LDAPS policy subscription failed")?;
        // Close the gap between the startup decision and subscription.
        if !enabled(tx.app_pool()).await? {
            return Ok(None);
        }
        let (server, listener) = self.bind(tx, worker, gate, denylist).await?;
        Ok(Some(Runtime {
            server,
            listener,
            pool: tx.app_pool().clone(),
            changes,
        }))
    }

    async fn bind(
        self,
        tx: &TxFactory,
        worker: &WorkerPool,
        gate: Arc<dyn ThreatGate>,
        denylist: &SessionDenylist,
    ) -> Result<(Arc<Server>, TcpListener), String> {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        denylist.attach_protocol(registry.clone());
        let server = Server::new(tx.clone(), Some(worker.admin_pool()), self.domain)
            .with_session_registry(registry)
            .with_threat_gate(gate)
            .with_max_connections(self.max_connections)
            .with_tls(self.tls);
        let listener = TcpListener::bind(self.address)
            .await
            .map_err(|e| format!("LDAPS bind failed: {e}"))?;
        Ok((Arc::new(server), listener))
    }
}

impl Runtime {
    pub(super) async fn run(self, stop: watch::Receiver<bool>) -> Result<(), String> {
        let mut changes = self.changes;
        let monitor = async {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    event = changes.recv() => {
                        if event.is_none() {
                            return Err("LDAPS policy subscription closed".to_owned());
                        }
                    }
                }
                if !enabled(&self.pool).await? {
                    return Ok(());
                }
            }
        };
        // Dropping serve closes the socket and aborts its owned session set.
        tokio::select! {
            result = self.server.serve(self.listener, stop) =>
                result.map_err(|e| format!("LDAPS listener failed: {e}")),
            result = monitor => {
                let reason = result.err().unwrap_or_else(|| "feature.ldap_gal disabled".into());
                eprintln!("setjoind: {reason}, closing LDAPS until restart");
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::future::BoxFuture;
    use setjoin_threat::{ConnectionMeta, ThreatAction};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| OsString::from(*v))
        }
    }

    #[tokio::test]
    async fn unconfigured_skips_the_database_and_tls() {
        let get = env(&[("LDAP_ADDR", ""), ("TLS_CERT", "unused")]);
        let unavailable = async { Err("unexpected feature lookup".into()) };
        assert!(Config::load(get, unavailable).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn disabled_skips_binding_and_lookup_errors_refuse_startup() {
        let get = env(&[("LDAPS_ADDR", "127.0.0.1:636")]);
        assert!(Config::load(&get, async { Ok(false) })
            .await
            .unwrap()
            .is_none());
        assert!(Config::load(get, async { Err("unavailable".into()) })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rejects_plaintext_invalid_settings_and_incomplete_identities() {
        for (key, value, expected) in [
            ("LDAP_ADDR", "127.0.0.1:389", "LDAP_ADDR"),
            ("LDAPS_ADDR", "bad-address", "LDAPS_ADDR"),
            ("LDAP_DOMAIN", "", "LDAP_DOMAIN"),
            ("LDAP_DOMAIN", "example,dc=test", "LDAP_DOMAIN"),
            ("LDAP_MAX_CONNS", "0", "LDAP_MAX_CONNS"),
            ("LDAP_MAX_CONNS", "invalid", "LDAP_MAX_CONNS"),
            ("LDAP_TLS_CERT_FILE", "partial", "complete TLS"),
            ("LDAP_TLS_KEY_FILE", "partial", "complete TLS"),
        ] {
            let pairs = [
                (key, value),
                ("LDAPS_ADDR", "127.0.0.1:636"),
                ("LDAP_DOMAIN", "example.test"),
                ("TLS_CERT_FILE", "fallback"),
                ("TLS_KEY_FILE", "fallback"),
            ];
            let error = Config::load(env(&pairs), async { Ok(true) })
                .await
                .err()
                .unwrap();
            assert!(error.contains(expected), "{key}: {error}");
        }
    }

    struct Reject;

    impl ThreatGate for Reject {
        fn intercept<'a>(
            &'a self,
            _: &'a ConnectionMeta,
        ) -> BoxFuture<'a, (ThreatAction, Duration)> {
            Box::pin(async { (ThreatAction::Reject, Duration::ZERO) })
        }
        fn record_result<'a>(
            &'a self,
            _: &'a ConnectionMeta,
            _: bool,
            _: i64,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn evaluate_post_auth<'a>(
            &'a self,
            _: &'a mut ConnectionMeta,
        ) -> BoxFuture<'a, (ThreatAction, String)> {
            Box::pin(async { (ThreatAction::Reject, String::new()) })
        }
    }

    #[tokio::test]
    async fn validates_pem_before_bind_and_serves_implicit_tls_until_shutdown() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = tempfile::NamedTempFile::new().unwrap();
        let key = tempfile::NamedTempFile::new().unwrap();
        let get = |name: &str| match name {
            "LDAP_TLS_CERT_FILE" => Some(cert.path().as_os_str().to_owned()),
            "LDAP_TLS_KEY_FILE" => Some(key.path().as_os_str().to_owned()),
            "LDAPS_ADDR" => Some("127.0.0.1:0".into()),
            "LDAP_DOMAIN" => Some("example.test".into()),
            _ => None,
        };
        std::fs::write(cert.path(), identity.cert.pem()).unwrap();
        let error = Config::load(get, async { Ok(true) }).await.err().unwrap();
        assert_eq!(error, "LDAPS TLS identity could not be loaded");
        std::fs::write(key.path(), identity.signing_key.serialize_pem()).unwrap();
        let app = AppPool::from_dsn("user=setjoin_app", 1).unwrap();
        let worker = WorkerPool::from_dsn("user=setjoin_worker", 1).unwrap();
        let tx = TxFactory::without_listener(app, Some(worker.admin_pool()));
        let denylist = SessionDenylist::new(worker.admin_pool());
        let load = || Config::load(get, async { Ok(true) });
        for (pool, expected) in [(None, "DB_WORKER_DSN"), (Some(&worker), "threat gate")] {
            let result = load()
                .await
                .unwrap()
                .unwrap()
                .start(Some(&tx), pool, None, Some(&denylist), None)
                .await;
            assert!(matches!(result, Err(error) if error.contains(expected)));
        }
        let config = load().await.unwrap().unwrap();
        let (server, listener) = config
            .bind(&tx, &worker, Arc::new(Reject), &denylist)
            .await
            .unwrap();
        assert!(server.tx_factory_wired());
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let mut roots = RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let client = ClientConfig::builder_with_provider(setjoin_tls::client_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connect = async {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _tls = tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            stop.send(true).unwrap();
        };
        timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(server.serve(listener, rx), connect);
            result.unwrap();
        })
        .await
        .unwrap();
    }
}
