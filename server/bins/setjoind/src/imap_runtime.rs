//! IMAP accepts systemd sockets named imap (143 with STARTTLS) and imaps (993 with TLS).
//!
//! Startup checks the following requirements before a listener can accept connections.
//! - The shared threat gate (#420) must be wired: an `Unwired` policy is refused,
//!   and no allow-all gate exists to pass instead.
//! - `imaps` needs a certificate pair; a plain `imap` socket needs one too unless
//!   it is a loopback listener.
//!
//! Settings include `DB_DSN`, `IMAP_DB_POOL` (default 16),
//! `IMAP_MAX_CONNS` (500) and `IMAP_PER_USER_MAX_CONNS` (10) per listener, and the certificate pair
//! `IMAP_TLS_CERT_FILE`/`IMAP_TLS_KEY_FILE` (fallback `TLS_CERT_FILE`/`TLS_KEY_FILE`).
use setjoin_imap::{
    literal_plus_cap_guard::TenantBudget,
    namespace_acl_guard, quota_tree_guard,
    runtime_guard_chain::{Append, Denial, Destination, ImapRuntimeGuardChain},
    AuthWebhooks, ProtocolSessionRegistry, Server, ThreatGate, ThreatPolicy, WebhookPolicy,
};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::{net::TcpListener, sync::watch};

pub struct ImapRuntime {
    listeners: Vec<(Arc<Server>, TcpListener)>,
    app_pool: setjoin_pg::AppPool,
    registry: Arc<ProtocolSessionRegistry>,
    org_enabled: Arc<AtomicBool>,
    revocations: Arc<setjoin_authz::session_denylist::SessionDenylist>,
    direct: String,
    listen_hub: Option<setjoin_pg::ListenHub>,
}

fn number<T: std::str::FromStr>(
    get: &dyn Fn(&str) -> Option<String>,
    var: &str,
    default: T,
) -> Result<T, String> {
    match get(var).filter(|v| !v.is_empty()) {
        Some(v) => v.trim().parse().map_err(|_| format!("{var}: not a number")),
        None => Ok(default),
    }
}

fn certificate_pair(
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let pick = |a: &str, b: &str| {
        get(a)
            .filter(|v| !v.is_empty())
            .or_else(|| get(b).filter(|v| !v.is_empty()))
    };
    match (
        pick("IMAP_TLS_CERT_FILE", "TLS_CERT_FILE")
            .or_else(|| get("TLS_CERT").filter(|v| !v.is_empty())),
        pick("IMAP_TLS_KEY_FILE", "TLS_KEY_FILE")
            .or_else(|| get("TLS_KEY").filter(|v| !v.is_empty())),
    ) {
        (Some(cert), Some(key)) => Ok(Some((cert.into(), key.into()))),
        (None, None) => Ok(None),
        _ => Err("IMAP TLS needs both a certificate and a key file".into()),
    }
}

/// Build the listeners from the sockets systemd handed over. `None` when none
/// were passed.
pub fn start(
    plain: Option<TcpListener>,
    implicit: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<dyn ThreatGate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
) -> Result<Option<ImapRuntime>, String> {
    start_with_tx_factory(plain, implicit, get, gate, webhooks, None)
}

pub fn start_with_tx_factory(
    plain: Option<TcpListener>,
    implicit: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<dyn ThreatGate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
    shared_tx: Option<setjoin_authz::principals::TxFactory>,
) -> Result<Option<ImapRuntime>, String> {
    let store = crate::blob_store::S3Store::from_env()
        .ok()
        .map(|s| Arc::new(s) as Arc<dyn crate::blob_store::ObjectStore>);
    start_with_store(plain, implicit, get, gate, webhooks, shared_tx, store)
}

/// Both activated listeners use the gateway's existing bounded object reader.
/// Without a store, only messages that need no objects can supply body bytes.
pub fn start_with_store(
    plain: Option<TcpListener>,
    implicit: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<dyn ThreatGate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
    shared_tx: Option<setjoin_authz::principals::TxFactory>,
    store: Option<Arc<dyn crate::blob_store::ObjectStore>>,
) -> Result<Option<ImapRuntime>, String> {
    if plain.is_none() && implicit.is_none() {
        return Ok(None);
    }
    let Some(gate) = gate else {
        return Err(
            "IMAP activation refused: the shared threat gate (#420) is not wired; Rust IMAP does not run without it"
                .into(),
        );
    };
    let Some(webhooks) = webhooks else {
        return Err(
            "IMAP activation refused: the webhook dispatcher is not wired; Rust IMAP would drop auth.login events"
                .into(),
        );
    };
    let dsn = get("DB_DSN")
        .filter(|v| !v.is_empty())
        .ok_or("DB_DSN is required for IMAP")?;
    let pool: usize = number(get, "IMAP_DB_POOL", 16)?;
    let registry = Arc::new(setjoin_imap::ProtocolSessionRegistry::default());
    let worker =
        setjoin_pg::WorkerPool::from_dsn(get("DB_WORKER_DSN").as_deref().unwrap_or_default(), 4)
            .map_err(|e| e.0)?;
    let revocations = Arc::new(setjoin_authz::session_denylist::SessionDenylist::new(
        worker.admin_pool(),
    ));
    revocations.attach_protocol(registry.clone());
    let direct = get("DB_DIRECT_DSN")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| dsn.clone());
    let max_conns: usize = number(get, "IMAP_MAX_CONNS", 500)?;
    let per_user: i64 = number(get, "IMAP_PER_USER_MAX_CONNS", 10)?;
    let pair = certificate_pair(get)?;
    let tx_factory = match shared_tx {
        Some(tx) => tx,
        None => {
            let mut app_pool = setjoin_pg::AppPool::from_dsn(&dsn, pool)
                .map_err(|e| format!("IMAP DB_DSN: {e}"))?;
            let enc = get("DB_ENCRYPTION_KEY").unwrap_or_default();
            let hmac = get("AUDIT_HMAC_KEY").unwrap_or_default();
            if !enc.is_empty() || !hmac.is_empty() {
                app_pool = app_pool.with_audit_keys(enc.clone(), hmac.clone());
            }
            let admin_pool = match get("DB_WORKER_DSN").filter(|v| !v.is_empty()) {
                Some(worker_dsn) => {
                    let mut wp = setjoin_pg::WorkerPool::from_dsn(&worker_dsn, pool.clamp(2, 4))
                        .map_err(|e| format!("IMAP DB_WORKER_DSN: {e}"))?;
                    if !enc.is_empty() || !hmac.is_empty() {
                        wp = wp.with_audit_keys(enc, hmac);
                    }
                    Some(wp.admin_pool())
                }
                None => None,
            };
            setjoin_authz::principals::TxFactory::without_listener(app_pool, admin_pool)
        }
    };
    let app_pool = tx_factory.app_pool().clone();
    let org_enabled = Arc::new(AtomicBool::new(true));
    let build = |tls: Option<&(PathBuf, PathBuf)>, implicit: bool| -> Result<Server, String> {
        let server = Server::new(
            tx_factory.clone(),
            ThreatPolicy::Enforced(gate.clone()),
            WebhookPolicy::Wired(Arc::new(AuthEvents(webhooks.clone()))),
        )
        .with_session_registry(registry.clone())
        .with_org_enabled(org_enabled.clone())
        .with_max_connections(max_conns)
        .with_per_user_max(per_user);
        let server = if let Some(store) = store.clone() {
            server.with_blob_reader(move |key, maximum| {
                let store = store.clone();
                Box::pin(async move { store.read(&key, maximum).await })
            })
        } else {
            server
        };
        let server = match (tls, implicit) {
            (Some((cert, key)), true) => server.with_tls_files(cert.clone(), key.clone())?,
            (Some((cert, key)), false) => server.with_starttls_files(cert.clone(), key.clone())?,
            (None, _) => server,
        };
        if !server.threat_enforced() {
            return Err("IMAP activation refused: threat policy is not enforced".into());
        }
        if !server.webhooks_wired() {
            return Err("IMAP activation refused: auth webhooks are not wired".into());
        }
        Ok(server)
    };
    let mut listeners = Vec::new();
    if let Some(socket) = plain {
        let addr = socket
            .local_addr()
            .map_err(|e| format!("IMAP socket address: {e}"))?;
        if pair.is_none() && !addr.ip().is_loopback() {
            return Err(format!(
                "IMAP listener {addr} is beyond loopback and has no TLS certificate pair"
            ));
        }
        listeners.push((Arc::new(build(pair.as_ref(), false)?), socket));
    }
    if let Some(socket) = implicit {
        let Some(pair) = pair.as_ref() else {
            return Err(
                "imaps socket is activated but no TLS certificate pair is configured".into(),
            );
        };
        listeners.push((Arc::new(build(Some(pair), true)?), socket));
    }
    Ok(Some(ImapRuntime {
        listeners,
        app_pool,
        registry,
        org_enabled,
        revocations,
        direct,
        listen_hub: None,
    }))
}

async fn refresh_imap_switch(
    pool: &setjoin_pg::AppPool,
    org_enabled: &AtomicBool,
    registry: &ProtocolSessionRegistry,
) {
    if let Ok(rows) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        pool.run_public_read_pipelined(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.imap'",
            &[],
        ),
    )
    .await
    .and_then(|r| Ok(r.ok()))
    {
        if let Some(enabled) =
            rows.and_then(|r| r.first().and_then(|row| row.try_get::<_, bool>(0).ok()))
        {
            org_enabled.store(enabled, Ordering::Release);
            if !enabled {
                registry.evict_all();
            }
        }
    }
}

impl ImapRuntime {
    /// Preflight a staged APPEND using the authenticated session's close signal
    /// and namespace, the shared tenant budget and a locked quota snapshot.
    /// Keep denials off the wire. Recheck authority at commit and settle the
    /// reservation on the same tree once the transaction outcome is known.
    pub fn preflight_append(
        close: Option<&watch::Receiver<bool>>,
        namespace: &namespace_acl_guard::Guard<'_>,
        literals: &TenantBudget,
        quotas: &mut quota_tree_guard::Guard<'_>,
        destination: Destination<'_>,
        command: Append<'_>,
        now: i64,
    ) -> Result<quota_tree_guard::Reservation, Denial> {
        ImapRuntimeGuardChain {
            close: close.ok_or(Denial::SessionUnavailable)?,
            namespace,
            literals,
            quotas,
        }
        .evaluate(destination, command, now)
    }

    pub fn with_listen_hub(mut self, hub: setjoin_pg::ListenHub) -> Self {
        self.listen_hub = Some(hub);
        self
    }

    /// Serve until `stop` flips; sessions end with the listener.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        // A cold registry cannot reject already-revoked password sessions.
        // Retry bounded snapshots before polling any listener, and let shutdown
        // cancel both an in-flight read and the retry delay.
        refresh_imap_switch(&self.app_pool, &self.org_enabled, &self.registry).await;
        loop {
            if *stop.borrow() {
                return;
            }
            let loaded = tokio::select! {
                _ = stop.changed() => return,
                result = tokio::time::timeout(std::time::Duration::from_secs(2), self.revocations.refresh_once()) => matches!(result, Ok(Ok(()))),
            };
            if loaded {
                break;
            }
            eprintln!("IMAP revocation snapshot unavailable; retrying before accepting sessions");
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {},
            }
        }
        let mut tasks = tokio::task::JoinSet::new();
        let mut switch_stop = stop.clone();
        let switch_exec = self.app_pool.clone();
        let switch_flag = self.org_enabled.clone();
        let switch_reg = self.registry.clone();
        let switch_hub = self.listen_hub.clone();
        let switch_direct = self.direct.clone();
        tasks.spawn(async move {
            let mut sub = match &switch_hub {
                Some(hub) => hub.subscribe("config_changed").await.ok(),
                None => None,
            };
            let mut direct_listener = if sub.is_none() && !switch_direct.is_empty() {
                setjoin_pg::workers::DirectListener::connect(&switch_direct, "config_changed")
                    .await
                    .ok()
            } else {
                None
            };
            let mut ticks = tokio::time::interval(std::time::Duration::from_secs(30));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = switch_stop.changed() => break,
                    msg = async {
                        if let Some(s) = &mut sub {
                            s.recv().await.map(|ev| match ev {
                                setjoin_pg::listen_hub::ListenEvent::Notification(n) => n.payload,
                                setjoin_pg::listen_hub::ListenEvent::ResyncRequired { .. } => String::new(),
                            })
                        } else if let Some(l) = &mut direct_listener {
                            l.recv().await.map(|n| n.payload().to_owned())
                        } else {
                            std::future::pending::<Option<String>>().await
                        }
                    } => {
                        if msg.is_some() {
                            refresh_imap_switch(&switch_exec, &switch_flag, &switch_reg).await;
                        } else {
                            sub = None;
                            direct_listener = None;
                        }
                    }
                    _ = ticks.tick() => {
                        refresh_imap_switch(&switch_exec, &switch_flag, &switch_reg).await;
                    }
                }
            }
        });
        let mut revoked_stop = stop.clone();
        let hub = self.listen_hub;
        tasks.spawn(async move {
            let shutdown_fut = async move {
                while !*revoked_stop.borrow() {
                    if revoked_stop.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Some(hub) = hub {
                let _ = self.revocations.run_with_hub(hub, shutdown_fut).await;
            } else {
                let _ = self.revocations.run(self.direct, shutdown_fut).await;
            }
        });
        for (server, listener) in self.listeners {
            let stop = stop.clone();
            tasks.spawn(async move {
                let _ = server.serve(listener, stop).await;
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

/// Only organization subscriptions receive the generic `mailserver/auth` event
/// emitted for each IMAP LOGIN or AUTHENTICATE outcome.
pub struct AuthEvents(pub crate::webhook::Dispatcher);

impl AuthEvents {
    fn event(kind: &str, email: &str, provider: &str, ip: &str) -> crate::webhook::CloudEvent {
        crate::webhook::CloudEvent::new(
            "mailserver/auth",
            kind,
            serde_json::json!({"email": email, "provider": provider, "ip": ip}),
        )
    }
}

impl AuthWebhooks for AuthEvents {
    fn login<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .dispatch(&Self::event("auth.login", email, provider, ip))
                .await
        })
    }

    fn login_failed<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .dispatch(&Self::event("auth.login_failed", email, provider, ip))
                .await
        })
    }
}

/// Load shared policy and subscribe before activating a password listener.
pub async fn security(
    settings: &crate::configuration::Settings,
) -> Result<(Arc<setjoin_threat::Gate>, setjoin_threat::Watchers), String> {
    shared_security(settings, &["imap"]).await
}

/// Load the shared process-wide threat gate and its direct-DSN policy/toggle
/// watchers before admitting a listener (#355a).
pub async fn load_security(
    settings: &crate::configuration::Settings,
    label: &str,
) -> Result<(Arc<setjoin_threat::Gate>, setjoin_threat::Watchers), String> {
    load_security_with_hub(settings, label, None).await
}

/// Load the shared process-wide threat gate, optionally multiplexing its
/// watchers onto a shared [`setjoin_pg::ListenHub`] (#543).
pub async fn load_security_with_hub(
    settings: &crate::configuration::Settings,
    label: &str,
    hub: Option<&setjoin_pg::ListenHub>,
) -> Result<(Arc<setjoin_threat::Gate>, setjoin_threat::Watchers), String> {
    let request = settings.string("db.dsn");
    if request.is_empty() {
        return Err("DB_DSN is required for the protocol threat gate".into());
    }
    let direct = settings.string("db.direct_dsn");
    let worker = settings.string("db.worker_dsn");
    let pool = setjoin_pg::AppPool::from_dsn(&request, 8).map_err(|e| e.to_string())?;
    let worker = setjoin_threat::WorkerPools::from_dsns(&request, Some(&worker))
        .map_err(|e| e.to_string())?;
    let config = setjoin_threat::Config::from_lookup(&|_, path| {
        let value = settings.string(path);
        (!value.is_empty()).then_some(value)
    })?;
    let gate = setjoin_threat::Gate::load(
        pool,
        worker,
        config,
        setjoin_authz::geoip::CountryDb::from_env(),
    )
    .await
    .map_err(|e| format!("protocol threat gate initialization failed: {e}"))?;
    let watchers = if let Some(hub) = hub {
        setjoin_threat::Watchers::start_with_hub(gate.clone(), hub)
            .await
            .map_err(|e| e.to_string())?
    } else {
        let direct = if direct.is_empty() { &request } else { &direct };
        setjoin_threat::Watchers::start(
            gate.clone(),
            direct,
            &format!("setjoin-{label}-{}", std::process::id()),
        )
        .await
        .map_err(|e| e.to_string())?
    };
    Ok((gate, watchers))
}

/// The one process-wide threat gate for every activated password protocol
/// (IMAP #345, SMTP submission #501).
pub async fn shared_security(
    settings: &crate::configuration::Settings,
    protocols: &[&str],
) -> Result<(Arc<setjoin_threat::Gate>, setjoin_threat::Watchers), String> {
    load_security(settings, &protocols.join("-")).await
}

impl setjoin_smtp::submission::AuthWebhooks for AuthEvents {
    fn login<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .dispatch(&Self::event("auth.login", email, provider, ip))
                .await
        })
    }

    fn login_failed<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .dispatch(&Self::event("auth.login_failed", email, provider, ip))
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    #![forbid(unsafe_code)]

    use super::*;
    use setjoin_imap::{
        appendlimit_guard::Policy,
        idle_notify::FolderKey,
        namespace_acl_guard::{Guard, Mailbox},
        notify_event_guard::{Acl, Folder},
        quota_move::{Quota, QuotaResource, QuotaRoot},
        quota_root_guard::ScopedRoot,
        quota_tree_guard::{Binding, Role, Root, Scope, Usage},
        shared_namespace::{Grant, Permission},
    };

    const USER_ID: i64 = 2;

    fn preflight(close: Option<&watch::Receiver<bool>>) -> Result<Usage, Denial> {
        let scope = Scope {
            tenant_id: 1,
            user_id: USER_ID,
            mailbox_id: 3,
        };
        let folder = Folder {
            tenant_id: scope.tenant_id,
            key: FolderKey {
                user_id: scope.user_id,
                mailbox_id: scope.mailbox_id,
                tag_id: 4,
            },
        };
        let namespace =
            Guard::new(scope.tenant_id, scope.user_id, '/', Default::default()).unwrap();
        let literals = TenantBudget::new(scope.tenant_id, Default::default()).unwrap();
        let mut quotas = quota_tree_guard::Guard::new(
            scope,
            &[Root {
                scope,
                name: "",
                parent: None,
                used: Usage::default(),
                storage_limit: Some(1),
                message_limit: Some(1),
            }],
            &[Binding {
                folder,
                root: "",
                role: Role::Ordinary,
            }],
        )
        .unwrap();
        let resources = [QuotaResource::Storage, QuotaResource::Message].map(|resource| Quota {
            resource,
            usage: 0,
            limit: 1,
        });
        let destination = Destination {
            target: folder,
            mailbox: &Mailbox {
                folder,
                owner_user_id: Some(scope.user_id),
                path: "Inbox",
                acl: Some(Acl {
                    folder,
                    grant: Grant::Active(&[
                        Permission::Lookup,
                        Permission::Read,
                        Permission::Insert,
                    ]),
                    negative_rights: "",
                }),
            },
            read_only: false,
            immutable_keywords: &[],
            limits: Policy {
                tenant_id: scope.tenant_id,
                server_bytes: 4096,
                tenant_bytes: 4096,
                per_mailbox: false,
            },
            mailbox_bytes: None,
            roots: &[ScopedRoot {
                scope,
                root: QuotaRoot {
                    name: "",
                    resources: &resources,
                },
            }],
        };
        let command = Append {
            digits: "4",
            flags: &[],
            message: b"mail",
        };
        let result = ImapRuntime::preflight_append(
            close,
            &namespace,
            &literals,
            &mut quotas,
            destination,
            command,
            1,
        );
        let (used, pending) = quotas.usage(scope, "").unwrap();
        assert_eq!(used, Usage::default());
        match result {
            Ok(reservation) => {
                quotas.rollback(&reservation).unwrap();
                Ok(pending)
            }
            Err(denial) => {
                assert_eq!(pending, Usage::default());
                Err(denial)
            }
        }
    }

    #[test]
    fn append_denies_missing_or_disconnected_session() {
        assert_eq!(preflight(None), Err(Denial::SessionUnavailable));
        let (sender, close) = watch::channel(false);
        drop(sender);
        assert_eq!(preflight(Some(&close)), Err(Denial::SessionUnavailable));
    }

    #[test]
    fn append_denies_revoked_session() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let authenticated_at = std::time::SystemTime::now();
        let (sender, close) = watch::channel(false);
        let sender = Arc::new(sender);
        let _session = registry.register(USER_ID, authenticated_at, sender.clone());
        registry.apply(&setjoin_imap::RevocationRow {
            user_id: USER_ID,
            not_before: authenticated_at,
            expires_at: None,
            scope_all: true,
        });
        assert_eq!(preflight(Some(&close)), Err(Denial::Revoked));
    }

    #[test]
    fn append_reserves_quota_for_live_session() {
        let (_sender, close) = watch::channel(false);
        assert_eq!(
            preflight(Some(&close)),
            Ok(Usage {
                storage: 1,
                messages: 1,
            })
        );
    }
}
