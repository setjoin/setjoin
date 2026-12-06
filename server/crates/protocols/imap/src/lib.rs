//! IMAP listener, slice 1 (#343): greeting, STARTTLS/implicit TLS, LOGIN and
//! AUTHENTICATE PLAIN, SELECT/EXAMINE and the session-level commands of frozen
//! Go's `internal/imap`. The wire contract is Go's bytes (ARCH-029), so the
//! line framing and command parsing are a port of Go's lax parser rather than
//! a strict codec; see DOX.md. Protocols run in the gateway process, never
//! behind a TCP proxy. Commands owned by #344/#345 answer a distinct NO.
mod append;
mod auth;
mod conn;
mod folders;
mod hooks;
mod messages;
mod registry {
    pub use setjoin_threat::registry::*;
}
mod session;
mod tls;
mod tracker {
    pub use setjoin_threat::tracker::*;
}
mod transfer;

pub use hooks::{
    AuthWebhooks, ConnectionMeta, ThreatAction, ThreatGate, ThreatPolicy, WebhookPolicy,
};
pub use registry::{ProtocolSessionRegistry, RevocationRow};
pub use tls::{server_config as production_tls, server_config_with_pqc as production_tls_with_pqc};

use std::{io, path::PathBuf, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use tokio_rustls::rustls::ServerConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsMode {
    /// No certificate: no STARTTLS, plaintext authentication allowed (Go
    /// without `SetTLS`/`SetSTARTTLS`).
    None,
    Starttls,
    Implicit,
}

pub struct Server {
    pub(crate) db: setjoin_pg::ScopedExecutor,
    pub(crate) auth_db: Option<setjoin_pg::ScopedExecutor>,
    pub(crate) tx_factory: Option<setjoin_authz::principals::TxFactory>,
    pub(crate) tls: Option<Arc<ServerConfig>>,
    pub(crate) mode: TlsMode,
    pub(crate) threat: ThreatPolicy,
    pub(crate) webhooks: WebhookPolicy,
    pub(crate) registry: Option<Arc<ProtocolSessionRegistry>>,
    pub(crate) users: tracker::ConnTracker,
    /// Go's 60 s verification cache, bounded and per listener (#355-0).
    pub(crate) passwords: setjoin_authz::basic::PasswordCache,
    org_enabled: Option<Arc<std::sync::atomic::AtomicBool>>,
    max_connections: usize,
}

impl Server {
    /// The threat and webhook seams are explicit arguments so a caller cannot
    /// forget them; see [`ThreatPolicy`].
    pub fn new(
        db: setjoin_pg::ScopedExecutor,
        threat: ThreatPolicy,
        webhooks: WebhookPolicy,
    ) -> Self {
        let tx_factory = db
            .try_app_pool()
            .map(setjoin_authz::principals::TxFactory::new);
        Self {
            db,
            auth_db: None,
            tx_factory,
            tls: None,
            mode: TlsMode::None,
            threat,
            webhooks,
            registry: None,
            users: tracker::ConnTracker::default(),
            passwords: setjoin_authz::basic::PasswordCache::new(),
            org_enabled: None,
            max_connections: 0,
        }
    }

    /// Attach the dedicated pre-auth credential-lookup executor (`DB_WORKER_DSN`
    /// / `setjoin_worker`, `BYPASSRLS`) for `users`/`app_passwords` verification
    /// under `V288` `FORCE RLS`. Post-auth IMAP commands stay on `self.db` /
    /// `self.tx_factory` (`setjoin_app`, `NOBYPASSRLS`).
    pub fn with_auth_db(mut self, auth_db: setjoin_pg::ScopedExecutor) -> Self {
        self.auth_db = Some(auth_db);
        self
    }

    /// Attach a shared capability-gated [`setjoin_authz::principals::TxFactory`]
    /// backed by `AppPool` (`setjoin_app`, `NOBYPASSRLS`).
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = Some(tx_factory);
        self
    }

    /// Whether a capability-gated `TxFactory` is wired for authenticated commands.
    pub fn tx_factory_wired(&self) -> bool {
        self.tx_factory.is_some()
    }

    /// Implicit TLS (`SetTLS`): plaintext authentication is refused.
    pub fn with_tls(mut self, tls: Arc<ServerConfig>) -> Self {
        self.tls = Some(tls);
        self.mode = TlsMode::Implicit;
        self
    }

    /// Explicit upgrade (`SetSTARTTLS`): authentication is refused until it.
    pub fn with_starttls(mut self, tls: Arc<ServerConfig>) -> Self {
        self.tls = Some(tls);
        self.mode = TlsMode::Starttls;
        self
    }

    /// Production STARTTLS: validates the pair at start (refusing a bad pair)
    /// and backs upgrades with [`setjoin_tls::ReloadingPem`] so rotated PEM
    /// files are served without a restart while corrupt writes retain the
    /// last-known-good certificate (#559).
    pub fn with_starttls_files(mut self, cert: PathBuf, key: PathBuf) -> Result<Self, String> {
        self.tls = Some(tls::server_config(&cert, &key)?);
        self.mode = TlsMode::Starttls;
        Ok(self)
    }

    /// Production implicit TLS (IMAPS): validates the pair at start and backs
    /// handshakes with [`setjoin_tls::ReloadingPem`] for zero-downtime hot
    /// reload (#559).
    pub fn with_tls_files(mut self, cert: PathBuf, key: PathBuf) -> Result<Self, String> {
        self.tls = Some(tls::server_config(&cert, &key)?);
        self.mode = TlsMode::Implicit;
        Ok(self)
    }

    /// 0 = unlimited. Connections beyond the cap wait to be accepted, as Go's
    /// `LimitListener` does.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Per authenticated user; 0 = unlimited.
    pub fn with_per_user_max(self, max: i64) -> Self {
        self.users.set_max(max);
        self
    }

    pub fn with_session_registry(mut self, registry: Arc<ProtocolSessionRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Live org-level `feature.imap` gate checked on accept (#762).
    pub fn with_org_enabled(mut self, enabled: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.org_enabled = Some(enabled);
        self
    }

    /// Live verification-cache entries (test observation of the per-listener cache).
    #[doc(hidden)]
    pub fn cached_passwords(&self) -> usize {
        self.passwords.len()
    }

    /// Verification-cache hits so far (test observation; N2 hit counter).
    #[doc(hidden)]
    pub fn cached_password_hits(&self) -> usize {
        self.passwords.hits()
    }

    pub fn threat_enforced(&self) -> bool {
        self.threat.is_enforced()
    }

    /// Whether `auth.login` / `auth.login_failed` reach a sink. A deployment must not
    /// activate a server that drops them (Go's daemon always has its dispatcher).
    pub fn webhooks_wired(&self) -> bool {
        matches!(self.webhooks, WebhookPolicy::Wired(_))
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut sessions = tokio::task::JoinSet::new();
        let slots = (self.max_connections > 0)
            .then(|| Arc::new(tokio::sync::Semaphore::new(self.max_connections)));
        loop {
            while sessions.try_join_next().is_some() {}
            let permit = tokio::select! {biased;
                _ = stop.changed() => break,
                p = async { match &slots { Some(s) => s.clone().acquire_owned().await.ok(), None => None } } => p,
            };
            let (socket, _) = tokio::select! {biased;
                _ = stop.changed() => break,
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    // Go logs and keeps accepting.
                    Err(_) => continue,
                },
            };
            if self
                .org_enabled
                .as_ref()
                .is_some_and(|e| !e.load(std::sync::atomic::Ordering::Acquire))
            {
                drop(socket);
                continue;
            }
            let server = self.clone();
            sessions.spawn(async move {
                let _permit = permit;
                session::handle(server, socket).await;
            });
        }
        sessions.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod proptest_test;
