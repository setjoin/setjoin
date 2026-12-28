//! IMAP listener for the in-process server. Session commands (#343),
//! message operations (#344) and folder changes (#345) share one connection,
//! scoped principal and selected mailbox.
pub mod acl_admin_guard;
pub mod acl_rights_matrix;
pub mod annotate_metadata_cap_guard;
mod append;
pub mod append_literal_cap_guard;
pub mod appendlimit_guard;
mod auth;
pub mod compress_deflate_budget;
pub mod compress_ratio_guard;
pub mod condstore_modseq_cap_guard;
pub mod condstore_sync_guard;
mod conn;
pub mod connection_budget;
pub mod esearch_return_cap_guard;
pub mod exchange_extensions;
pub mod exchange_idle_bridge;
pub mod expunge_batch_fence_guard;
pub mod expunge_batch_guard;
pub mod expunge_silent_uid_fence_guard;
pub mod expunge_vanished_plan;
pub mod fetch_body_budget_guard;
pub mod fetch_body_section_cap_guard;
pub mod flag_mutation_acl_guard;
mod folders;
mod hierarchy;
mod hooks;
pub mod id_command_guard;
mod idle;
pub mod idle_notify;
pub mod idle_rate_guard;
pub mod idle_session_cap_guard;
pub mod idle_watcher_cap_guard;
pub mod imap_append_literal_cap_guard;
pub mod imap_condstore_modseq_guard;
pub mod imap_fetch_body_section_cap_guard;
pub mod imap_id_param_cap_guard;
pub mod imap_idle_conn_cap_guard;
pub mod imap_literal_plus_size_cap_guard;
pub mod imap_move_expunge_hold_guard;
pub mod imap_move_uidplus_cap_guard;
pub mod imap_namespace_acl_fence_guard;
pub mod imap_quota_acl_fence_guard;
pub mod imap_quota_root_bound_guard;
pub mod imap_quota_root_cap_guard;
pub mod imap_quota_set_acl_guard;
pub mod imap_recoverable_hold_guard;
pub mod imap_search_cost_budget_guard;
pub mod imap_search_cost_cap_guard;
pub mod imap_sort_thread_depth_guard;
pub mod imap_thread_depth_cap_guard;
pub mod list_pattern_dos_guard;
pub mod list_status_guard;
pub mod literal_plus_cap_guard;
pub mod literal_plus_size_guard;
mod messages;
pub mod metadata_annot_guard;
pub mod move_batch_cap_guard;
pub mod move_batch_guard;
pub mod multiappend_batch_plan;
pub mod multiappend_cap_guard;
pub mod namespace_acl_guard;
pub mod namespace_prefix_cap_guard;
pub mod notify_event_guard;
mod oauth;
pub mod proxy_reply_dn_resolver;
pub mod qresync_modseq_fence;
pub mod qresync_param_cap_guard;
pub mod qresync_plan;
pub mod quota_move;
pub mod quota_root_guard;
pub mod quota_root_policy_guard;
pub mod quota_status_acl_guard;
pub mod quota_tree_guard;
mod registry {
    pub use setjoin_threat::registry::*;
}
pub mod runtime_guard_chain;
pub mod search_ast_planner;
pub mod search_query_depth_guard;
pub mod select_mailbox_acl_guard;
mod session;
pub mod shared_namespace;
pub mod sort_collation_plan;
pub mod sort_thread;
pub mod sort_thread_depth_cap;
pub mod sort_thread_depth_guard;
pub mod special_use_flag_acl_guard;
pub mod special_use_mapper;
pub mod status_batch_cap_guard;
pub mod thread_references_plan;
mod tls;
mod tracker {
    pub use setjoin_threat::tracker::*;
}
mod transfer;

pub use hooks::{
    AuthHooks, AuthWebhooks, BearerIdentity, ConnectionMeta, MailboxChange, MailboxChanges,
    ThreatAction, ThreatGate, ThreatPolicy, WebhookPolicy,
};
pub use registry::{ProtocolSessionRegistry, RevocationRow};
pub use tls::{server_config as production_tls, server_config_with_pqc as production_tls_with_pqc};

use std::{io, path::PathBuf, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use tokio_rustls::rustls::ServerConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsMode {
    /// No certificate. Local tests may authenticate without STARTTLS.
    None,
    Starttls,
    Implicit,
}

pub struct Server {
    pub(crate) tx_factory: setjoin_authz::principals::TxFactory,
    pub(crate) tls: Option<Arc<ServerConfig>>,
    pub(crate) mode: TlsMode,
    pub(crate) threat: ThreatPolicy,
    pub(crate) webhooks: WebhookPolicy,
    auth_hooks: Option<Arc<dyn AuthHooks>>,
    mailbox_changes: Option<Arc<dyn MailboxChanges>>,
    blob_reader: Option<Arc<session::BlobReader>>,
    pub(crate) registry: Option<Arc<ProtocolSessionRegistry>>,
    pub(crate) users: tracker::ConnTracker,
    /// Bounded 60 s verification cache per listener (#355-0).
    pub(crate) passwords: setjoin_authz::basic::PasswordCache,
    org_enabled: Option<Arc<std::sync::atomic::AtomicBool>>,
    max_connections: usize,
}

impl Server {
    /// The threat and webhook seams are explicit arguments so a caller cannot
    /// forget them; see [`ThreatPolicy`].
    pub fn new(
        tx_factory: setjoin_authz::principals::TxFactory,
        threat: ThreatPolicy,
        webhooks: WebhookPolicy,
    ) -> Self {
        Self {
            tx_factory,
            tls: None,
            mode: TlsMode::None,
            threat,
            webhooks,
            auth_hooks: None,
            mailbox_changes: None,
            blob_reader: None,
            registry: None,
            users: tracker::ConnTracker::default(),
            passwords: setjoin_authz::basic::PasswordCache::new(),
            org_enabled: None,
            max_connections: 0,
        }
    }

    /// Enable bearer SASL over TLS. All normal IMAP admission checks still apply.
    pub fn with_auth_hooks(mut self, hooks: Arc<dyn AuthHooks>) -> Self {
        self.auth_hooks = Some(hooks);
        self
    }

    /// Advertise IDLE and subscribe to changes for the selected folder.
    pub fn with_mailbox_changes(mut self, changes: Arc<dyn MailboxChanges>) -> Self {
        self.mailbox_changes = Some(changes);
        self
    }

    /// Replace the shared capability-gated [`setjoin_authz::principals::TxFactory`]
    /// backed by `AppPool` (`setjoin_app`, `NOBYPASSRLS`) and encapsulated
    /// `AdminWorkerPool` (`setjoin_worker`, `BYPASSRLS`).
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }

    /// Whether a capability-gated `TxFactory` is wired for authenticated commands.
    pub fn tx_factory_wired(&self) -> bool {
        true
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

    /// 0 = unlimited. Connections beyond the cap wait to be accepted.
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
    /// activate a server that drops them.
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
