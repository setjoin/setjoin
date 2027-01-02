//! Read-only LDAP GAL protocol listener. Transport is owned here; ldap3_proto
//! is solely the BER codec. Each request is handled in this process.
#![forbid(unsafe_code)]

pub mod abp_directory_engine;
pub mod abp_filter;
pub mod abp_gal_filter;
pub mod account_lockout_eval;
pub mod ad_schema_map;
pub mod address_list_eval;
pub mod anr_gal_ranker;
pub mod anr_query_cap;
pub mod anr_resolver;
pub mod attr_filter_depth_guard;
pub mod attr_redaction_acl;
pub mod bind_throttle_guard;
mod cancel;
pub mod control_allowlist;
pub mod control_allowlist_guard;
pub mod deref_alias_policy_guard;
mod directory;
pub mod dirsync_cookie_plan;
pub mod dirsync_delta_cap;
pub mod dn_depth_guard;
pub mod dynamic_dl_eval;
pub mod extended_dn_guard;
pub mod extop_allowlist_guard;
mod filter;
pub mod filter_ast_depth_guard;
pub mod gal_filter;
pub mod group_nesting_cap;
pub mod ldap_abandon_cancel_bind_guard;
pub mod ldap_abp_gal_filter_guard;
pub mod ldap_abp_gal_guard;
pub mod ldap_bind_dn_escape_guard;
pub mod ldap_bind_dn_syntax_guard;
pub mod ldap_bind_mech_floor_guard;
pub mod ldap_channel_binding_guard;
pub mod ldap_compare_attr_acl_guard;
pub mod ldap_compare_rate_cap_guard;
pub mod ldap_deref_alias_ban_guard;
pub mod ldap_deref_alias_cap_guard;
pub mod ldap_extended_oid_allow_guard;
pub mod ldap_filter_ast_depth_guard;
pub mod ldap_filter_depth_cap_guard;
pub mod ldap_modify_dn_depth_guard;
pub mod ldap_modify_dn_move_guard;
pub mod ldap_paged_cookie_bind_guard;
pub mod ldap_paged_cookie_cap_guard;
pub mod ldap_paged_size_floor_guard;
pub mod ldap_referral_hop_cap_guard;
pub mod ldap_sync_cookie_cap_guard;
pub mod ldap_vlv_offset_cap_guard;
pub mod memberof_backlink_eval;
pub mod moddn_scope_acl_guard;
pub mod modify_dn_scope_guard;
pub mod paged_cookie_guard;
pub mod paged_results_cookie_guard;
pub mod paged_session_cap;
pub mod password_modify_policy_guard;
pub mod password_policy_eval;
pub mod proxy_address_attr;
pub mod proxy_address_resolver;
pub mod range_retrieval_guard;
pub mod referral_chase_block_guard;
pub mod referral_ssrf_guard;
pub mod sasl_bind_mech_floor_guard;
pub mod sasl_ssf_floor_guard;
pub mod schema_attr_acl_guard;
pub mod schema_attr_validator;
pub mod schema_query_cap_guard;
pub mod search_base_scope_guard;
pub mod search_page_cap_guard;
pub mod search_timeout_guard;
pub mod sort_key_allowlist;
pub mod sync_repl_cookie_guard;
mod tls;
pub mod vlv_cursor_cap;
pub mod vlv_offset_bounds_guard;
pub mod vlv_sort_control_guard;
pub mod vlv_sort_plan;
pub mod vlv_window_budget_guard;
pub mod vlv_window_cap_guard;
mod wire;
use futures_util::{SinkExt, StreamExt};
use ldap3_proto::{proto::*, LdapCodec};
use setjoin_authz::principals::{MailboxPrincipal, PrincipalError, TxFactory, UserPrincipal};
use setjoin_pg::AdminWorkerPool;
use std::{io, sync::Arc};
pub use tls::{server_config as production_tls, server_config_with_pqc as production_tls_with_pqc};
use tokio_util::codec::Framed;
pub(crate) fn result(code: LdapResultCode) -> LdapResult {
    LdapResult {
        code,
        matcheddn: String::new(),
        message: String::new(),
        referral: vec![],
    }
}
use tokio::{net::TcpListener, sync::watch};

#[derive(Clone)]
pub(crate) struct BoundPrincipal {
    pub(crate) user: UserPrincipal,
    pub(crate) mailbox: Option<MailboxPrincipal>,
}

type Batch = (
    Vec<LdapMsg>,
    tokio::sync::OwnedSemaphorePermit,
    Option<tokio::sync::OwnedSemaphorePermit>,
    cancel::Registration,
);

/// Disabled is an explicit unwired configuration; listeners refuse to serve it.
#[derive(Clone, Default)]
pub enum ThreatPolicy {
    Enforced(Arc<dyn setjoin_threat::ThreatGate>),
    #[default]
    Disabled,
}
#[derive(Clone)]
pub struct Server {
    tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    threat: ThreatPolicy,
    tx_factory: Option<TxFactory>,
    gal_worker: Option<AdminWorkerPool>,
    domain: String,
    starttls: bool,
    max_connections: Option<usize>,
    inflight: Arc<tokio::sync::Semaphore>,
    passwords: Arc<setjoin_authz::basic::PasswordCache>,
    registry: Option<Arc<setjoin_threat::registry::ProtocolSessionRegistry>>,
}
impl Default for Server {
    fn default() -> Self {
        Self {
            tls: None,
            threat: ThreatPolicy::Disabled,
            tx_factory: None,
            gal_worker: None,
            domain: String::new(),
            starttls: false,
            max_connections: None,
            inflight: Arc::new(tokio::sync::Semaphore::new(128)),
            passwords: Arc::new(setjoin_authz::basic::PasswordCache::new()),
            registry: None,
        }
    }
}
impl Server {
    pub fn with_threat_gate(mut self, gate: Arc<dyn setjoin_threat::ThreatGate>) -> Self {
        self.threat = ThreatPolicy::Enforced(gate);
        self
    }

    pub fn with_tx_factory(
        mut self,
        tx_factory: TxFactory,
        gal_worker: Option<AdminWorkerPool>,
    ) -> Self {
        self.tx_factory = Some(tx_factory);
        self.gal_worker = gal_worker;
        self
    }

    pub fn tx_factory_wired(&self) -> bool {
        self.tx_factory.is_some()
    }

    /// Number of constant-time dummy password verifications spent on unknown,
    /// disabled, hash-less, or TOTP-refused accounts (#393 F7/N3).
    pub fn dummy_verifications(&self) -> usize {
        self.passwords.dummy_verifications()
    }

    pub fn with_session_registry(
        mut self,
        registry: Arc<setjoin_threat::registry::ProtocolSessionRegistry>,
    ) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn evict_all_sessions(&self) {
        if let Some(registry) = &self.registry {
            registry.evict_all();
        }
    }

    pub fn with_threat_policy(mut self, policy: ThreatPolicy) -> Self {
        self.threat = policy;
        self
    }

    pub fn with_max_inflight(mut self, total: usize) -> Self {
        self.inflight = Arc::new(tokio::sync::Semaphore::new(if total == 0 {
            128
        } else {
            total
        }));
        self
    }

    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = Some(max);
        self
    }

    pub fn with_starttls(mut self, tls: Arc<tokio_rustls::rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self.starttls = true;
        self
    }

    /// Production STARTTLS configuration backed by [`setjoin_tls::ReloadingPem`].
    /// Reject STARTTLS requests when this plaintext listener has no TLS configuration.
    pub fn with_starttls_files(
        mut self,
        cert: impl AsRef<std::path::Path>,
        key: impl AsRef<std::path::Path>,
    ) -> Result<Self, String> {
        self.tls = Some(tls::server_config(cert.as_ref(), key.as_ref())?);
        self.starttls = true;
        Ok(self)
    }

    pub fn new(
        tx_factory: TxFactory,
        gal_worker: Option<AdminWorkerPool>,
        domain: impl Into<String>,
    ) -> Self {
        Self {
            domain: domain.into(),
            ..Self::default()
        }
        .with_tx_factory(tx_factory, gal_worker)
    }
    pub fn with_tls(mut self, tls: Arc<tokio_rustls::rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self.starttls = false;
        self
    }
    /// Production implicit LDAPS configuration backed by [`setjoin_tls::ReloadingPem`]
    /// so rotated PEM files are served on new handshakes without restarting (#559).
    pub fn with_tls_files(
        mut self,
        cert: impl AsRef<std::path::Path>,
        key: impl AsRef<std::path::Path>,
    ) -> Result<Self, String> {
        self.tls = Some(tls::server_config(cert.as_ref(), key.as_ref())?);
        self.starttls = false;
        Ok(self)
    }
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        if !matches!(self.threat, ThreatPolicy::Enforced(_)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LDAP listener requires ThreatPolicy::Enforced",
            ));
        }
        let mut sessions = tokio::task::JoinSet::new();
        let cap = self.max_connections.unwrap_or(100);
        let slots = if cap == 0 {
            None
        } else {
            Some(Arc::new(tokio::sync::Semaphore::new(cap)))
        };
        let shutdown = stop.wait_for(|&requested| requested);
        tokio::pin!(shutdown);
        loop {
            while sessions.try_join_next().is_some() {}
            let permit = tokio::select! {biased;
                _=&mut shutdown=>break,
                p=async {match &slots{Some(slots)=>slots.clone().acquire_owned().await.ok(),None=>None}}=>p,
            };
            let (socket, peer) =
                tokio::select! {biased;_=&mut shutdown=>break,accept=listener.accept()=>accept?};
            let server = self.clone();
            sessions.spawn(async move {
                let _permit = permit;
                if let Some(tls) = server.tls.as_ref().filter(|_| !server.starttls) {
                    if let Ok(Ok(socket)) = tokio::time::timeout(
                        std::time::Duration::from_secs(15),
                        tokio_rustls::TlsAcceptor::from(tls.clone()).accept(socket),
                    )
                    .await
                    {
                        let _ = server
                            .session(socket, true, &peer.ip().to_canonical().to_string())
                            .await;
                    }
                } else {
                    let _ = server
                        .session(socket, false, &peer.ip().to_canonical().to_string())
                        .await;
                }
            });
        }
        sessions.shutdown().await;
        Ok(())
    }
    async fn authenticate(
        &self,
        email: &str,
        password: String,
        peer: &str,
    ) -> Result<BoundPrincipal, LdapResultCode> {
        let email = directory::bind_address(email, &self.domain)
            .ok_or(LdapResultCode::InvalidCredentials)?;
        let outcome = self.authenticate_inner(&email, password, peer).await;
        if let Some(tx_factory) = self.tx_factory.as_ref() {
            let app = tx_factory.app_pool();
            match &outcome {
                Ok(bp) => {
                    setjoin_authz::basic::record_event(
                        app,
                        Some(bp.user.user().get()),
                        "login",
                        "ldap",
                        &email,
                        Some(peer),
                    )
                    .await;
                }
                Err((uid, _)) => {
                    setjoin_authz::basic::record_event(
                        app,
                        *uid,
                        "login_failed",
                        "ldap",
                        &email,
                        Some(peer),
                    )
                    .await;
                }
            }
        }
        outcome.map_err(|(_, code)| code)
    }
    async fn authenticate_inner(
        &self,
        email: &str,
        password: String,
        peer: &str,
    ) -> Result<BoundPrincipal, (Option<i64>, LdapResultCode)> {
        use setjoin_threat::{ConnectionMeta, ThreatAction};
        let mut meta = ConnectionMeta {
            source_ip: peer.into(),
            username: email.to_owned(),
            protocol: "ldap".into(),
            ..Default::default()
        };
        if let ThreatPolicy::Enforced(gate) = &self.threat {
            let (action, delay) = gate.intercept(&meta).await;
            if action != ThreatAction::Allow {
                if matches!(action, ThreatAction::Reject | ThreatAction::Tarpitted)
                    && !delay.is_zero()
                {
                    tokio::time::sleep(delay).await;
                }
                return Err((None, LdapResultCode::InvalidCredentials));
            }
        }
        let result = self.credential(email, password).await;
        if let Some((_, app_password)) = result {
            meta.app_password = app_password;
        }
        if let ThreatPolicy::Enforced(gate) = &self.threat {
            gate.record_result(&meta, result.is_some(), result.map_or(0, |(u, _)| u))
                .await;
            if let Some((user, _)) = result {
                meta.user_id = user;
                if gate.evaluate_post_auth(&mut meta).await.0 != ThreatAction::Allow {
                    return Err((Some(user), LdapResultCode::InvalidCredentials));
                }
            }
        }
        let Some((user, _)) = result else {
            return Err((None, LdapResultCode::InvalidCredentials));
        };
        let Some(tx_factory) = self.tx_factory.as_ref() else {
            return Err((Some(user), LdapResultCode::InvalidCredentials));
        };
        if let Err(denial) = setjoin_authz::policy_gate::check_protocol_post_auth(
            tx_factory.app_pool(),
            setjoin_authz::policy_gate::ProtocolSurface::Ldap,
            user,
        )
        .await
        {
            let code = match denial {
                setjoin_authz::policy_gate::GateDenial::ProtocolDisabled(_) => {
                    LdapResultCode::Unavailable
                }
                _ => LdapResultCode::InvalidCredentials,
            };
            return Err((Some(user), code));
        }
        let authorized = setjoin_authz::authorize_basic_member_on_pool(
            tx_factory.app_pool(),
            user,
            email.to_owned(),
        )
        .await
        .map_err(|_| (Some(user), LdapResultCode::InvalidCredentials))?;
        let user_principal = tx_factory
            .mint_user_from_authorized(&authorized, peer)
            .await
            .map_err(|_| (Some(user), LdapResultCode::InvalidCredentials))?;
        let mailbox = match tx_factory
            .mint_primary_mailbox_from_authorized(&authorized, peer)
            .await
        {
            Ok(mb) => Some(mb),
            Err(PrincipalError::Forbidden("no primary mailbox")) => None,
            Err(_) => return Err((Some(user), LdapResultCode::InvalidCredentials)),
        };
        Ok(BoundPrincipal {
            user: user_principal,
            mailbox,
        })
    }
    async fn credential(&self, email: &str, password: String) -> Option<(i64, bool)> {
        let tx = self.tx_factory.as_ref()?;
        let policy = setjoin_authz::policy_gate::ProtocolSurface::Ldap.basic_policy()?;
        match setjoin_authz::basic::verify(tx, &self.passwords, email, &password, policy).await {
            setjoin_authz::basic::Verdict::AppPassword(verified) => Some((verified.user_id, true)),
            setjoin_authz::basic::Verdict::AccountPassword(verified) => {
                Some((verified.user_id, false))
            }
            setjoin_authz::basic::Verdict::Refused => None,
        }
    }
    async fn session<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        socket: S,
        secure: bool,
        peer: &str,
    ) -> io::Result<()> {
        use futures_util::{stream::FuturesUnordered, FutureExt};
        let framed = Framed::new(
            socket,
            wire::Codec(LdapCodec::new(Some((1 << 20) + 6), Some(40))),
        );
        let (mut sink, mut stream) = framed.split();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Batch>(16);
        let writer = async {
            while let Some((responses, _connection, _global, registration)) = rx.recv().await {
                for response in responses {
                    if registration.abandoned() {
                        break;
                    }
                    tokio::time::timeout(std::time::Duration::from_secs(30), sink.send(response))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "LDAP response write deadline")
                        })??;
                }
            }
            Ok::<_, io::Error>(())
        };
        let reader = async {
            let bound = std::sync::RwLock::<Option<BoundPrincipal>>::new(None);
            let (evict_tx, mut evict_rx) = watch::channel(false);
            let closer: setjoin_threat::registry::Closer = Arc::new(evict_tx);
            let mut _session_release: Option<setjoin_threat::registry::SessionRelease> = None;
            let registry = Arc::new(cancel::Registry::default());
            let slots = Arc::new(tokio::sync::Semaphore::new(16));
            let mut pending = FuturesUnordered::new();
            let mut held: Option<LdapMsg> = None;
            let mut binding = false;
            let mut bind_started_at = std::time::SystemTime::now();
            loop {
                tokio::select! {
                    _=async {
                        while !*evict_rx.borrow() {
                            if evict_rx.changed().await.is_err() {
                                std::future::pending::<()>().await;
                            }
                        }
                    } => return Ok(()),
                    _=tx.closed()=>return Err(io::Error::new(io::ErrorKind::BrokenPipe,"LDAP writer closed")),
                    permit=slots.clone().acquire_owned(),if !binding && held.as_ref().is_some_and(|m| !matches!(m.op,LdapOp::BindRequest(_)) || pending.is_empty())=>{
                        let (Some(message), Ok(permit)) = (held.take(), permit) else {
                            return Ok(());
                        };
                        if matches!(message.op,LdapOp::BindRequest(_)) {
                            // Bind is exclusive, but keep polling the transport so
                            // disconnect/Unbind drops its future and admission permits.
                            // Clear again after draining a previous Bind, even if
                            // global admission will reject this one as Busy.
                            *bound.write().unwrap_or_else(|e| e.into_inner()) = None;
                            binding = true;
                            bind_started_at = std::time::SystemTime::now();
                        }
                        let registered = registry.register(&message)?;
                        pending.push(self.admitted(message,secure,&bound,permit,registered,peer).boxed());
                    }
                    message=stream.next(),if held.is_none()=>{
                        let Some(message)=message else{return Ok(())};let message=message?;
                        if matches!(message.op,LdapOp::UnbindRequest){return Ok(())}
                        if let LdapOp::AbandonRequest(target) = message.op {
                            registry.abandon(message.msgid, target);
                            continue;
                        }
                        if matches!(message.op,LdapOp::BindRequest(_)) {
                            // Invalidate even if global admission returns Busy.
                            *bound.write().unwrap_or_else(|e| e.into_inner()) = None;
                            held=Some(message);
                            continue;
                        }
                        if binding {
                            held=Some(message);
                            continue;
                        }
                        match slots.clone().try_acquire_owned(){
                            Ok(permit)=>{
                                // A pipelined Abandon can arrive before the first poll.
                                let registered = registry.register(&message)?;
                                pending.push(self.admitted(message,secure,&bound,permit,registered,peer).boxed());
                            }
                            Err(_)=>held=Some(message),
                        }
                    }
                    responses=pending.next(),if !pending.is_empty()=>{
                        // An active Bind is the only outstanding operation.
                        if binding {
                            binding = false;
                            _session_release = None;
                            let uid = bound
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .as_ref()
                                .map_or(0, |bp| bp.user.user().get());
                            if uid > 0 {
                                if let Some(reg) = &self.registry {
                                    _session_release = Some(reg.register(
                                        uid,
                                        bind_started_at,
                                        closer.clone(),
                                    ));
                                }
                            }
                        }
                        if let Some(batch) = responses.flatten() {
                            tx.send(batch).await.map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"LDAP writer closed"))?;
                        }
                    }
                }
            }
        };
        tokio::select! {result=reader=>result,result=writer=>result}
    }
    async fn admitted(
        &self,
        message: LdapMsg,
        secure: bool,
        bound: &std::sync::RwLock<Option<BoundPrincipal>>,
        connection: tokio::sync::OwnedSemaphorePermit,
        (registration, mut cancelled): cancel::Pending,
        peer: &str,
    ) -> Option<Batch> {
        Some(match self.inflight.clone().try_acquire_owned() {
            Ok(global) => {
                let id = message.msgid;
                let compare = matches!(message.op, LdapOp::CompareRequest(_));
                let responses = tokio::select! {
                    biased;
                    Ok(()) = cancelled.changed() => {
                        if registration.abandoned() {
                            return None;
                        }
                        let res = result(LdapResultCode::Canceled);
                        let op = if compare {
                            LdapOp::CompareResult(res)
                        } else {
                            LdapOp::SearchResultDone(res)
                        };
                        vec![LdapMsg { msgid: id, op, ctrl: vec![] }]
                    }
                    response=self.operation(message,secure,bound,&registration.registry,peer)=>response,
                };
                (responses, connection, Some(global), registration)
            }
            Err(_) => (vec![busy(message)], connection, None, registration),
        })
    }
    async fn operation(
        &self,
        message: LdapMsg,
        secure: bool,
        bound: &std::sync::RwLock<Option<BoundPrincipal>>,
        registry: &Arc<cancel::Registry>,
        peer: &str,
    ) -> Vec<LdapMsg> {
        let principal = bound.read().unwrap_or_else(|e| e.into_inner()).clone();
        let op = match message.op {
            LdapOp::UnbindRequest | LdapOp::AbandonRequest(_) => return vec![],
            LdapOp::BindRequest(request) => {
                // A Bind starts a fresh authentication exchange. Retaining the
                // previous user on failure would retain their directory access.
                *bound.write().unwrap_or_else(|e| e.into_inner()) = None;
                let code = match request.cred {
                    _ if !secure => LdapResultCode::InappropriateAuthentication,
                    _ if request.version != 3 => LdapResultCode::ProtocolError,
                    // RFC 4513 anonymous and unauthenticated Simple Binds
                    // cannot establish a directory principal.
                    LdapBindCred::Simple(p) if request.dn.is_empty() || p.is_empty() => {
                        LdapResultCode::InappropriateAuthentication
                    }
                    LdapBindCred::Simple(password) => {
                        match self.authenticate(&request.dn, password, peer).await {
                            Ok(bp) => {
                                *bound.write().unwrap_or_else(|e| e.into_inner()) = Some(bp);
                                LdapResultCode::Success
                            }
                            Err(code) => code,
                        }
                    }
                    _ => LdapResultCode::AuthMethodNotSupported,
                };
                LdapOp::BindResponse(LdapBindResponse {
                    res: result(code),
                    saslcreds: None,
                })
            }
            LdapOp::SearchRequest(request) => {
                if let Some(principal) = principal.as_ref() {
                    return self
                        .search(principal, request, &message.ctrl)
                        .await
                        .into_iter()
                        .map(|op| LdapMsg {
                            msgid: message.msgid,
                            op,
                            ctrl: vec![],
                        })
                        .collect();
                }
                LdapOp::SearchResultDone(result(LdapResultCode::InsufficentAccessRights))
            }
            LdapOp::CompareRequest(request) => {
                if let Some(principal) = principal.as_ref() {
                    LdapOp::CompareResult(result(self.compare(principal, &request).await))
                } else {
                    LdapOp::CompareResult(result(LdapResultCode::InsufficentAccessRights))
                }
            }
            write @ (LdapOp::AddRequest(_)
            | LdapOp::DelRequest(_)
            | LdapOp::ModifyRequest(_)
            | LdapOp::ModifyDNRequest(_)) => {
                let mut res = result(LdapResultCode::UnwillingToPerform);
                res.message =
                    "LDAP GAL is read-only; use admin console or JMAP for provisioning".into();
                error_response(write, res)
            }
            LdapOp::ExtendedRequest(request) if request.name == cancel::OID => {
                let res = match cancel::target(request.value.as_deref()) {
                    Ok(id) => result(registry.cancel(id)),
                    Err(error) => {
                        let mut res = result(LdapResultCode::ProtocolError);
                        res.message = error;
                        res
                    }
                };
                LdapOp::ExtendedResponse(LdapExtendedResponse {
                    res,
                    name: None,
                    value: None,
                })
            }
            LdapOp::ExtendedRequest(request) if request.name.is_empty() => {
                LdapOp::ExtendedResponse(LdapExtendedResponse {
                    res: result(LdapResultCode::UnwillingToPerform),
                    name: None,
                    value: None,
                })
            }
            _ => {
                let mut res = result(LdapResultCode::UnwillingToPerform);
                res.message = "Operation not implemented by server".into();
                LdapOp::ExtendedResponse(LdapExtendedResponse {
                    res,
                    name: None,
                    value: None,
                })
            }
        };
        vec![LdapMsg {
            msgid: message.msgid,
            op,
            ctrl: vec![],
        }]
    }
}

// RFC 4511 requests retain their response application tag on refusal,
// including Busy before dispatch and writes sent to a read-only directory.
fn error_response(request: LdapOp, mut res: LdapResult) -> LdapOp {
    match request {
        LdapOp::BindRequest(_) => LdapOp::BindResponse(LdapBindResponse {
            res,
            saslcreds: None,
        }),
        LdapOp::SearchRequest(_) => LdapOp::SearchResultDone(res),
        LdapOp::CompareRequest(_) => {
            res.message.clear();
            LdapOp::CompareResult(res)
        }
        LdapOp::AddRequest(_) => LdapOp::AddResponse(res),
        LdapOp::DelRequest(_) => LdapOp::DelResponse(res),
        LdapOp::ModifyRequest(_) => LdapOp::ModifyResponse(res),
        LdapOp::ModifyDNRequest(_) => LdapOp::ModifyDNResponse(res),
        _ => LdapOp::ExtendedResponse(LdapExtendedResponse {
            res,
            name: None,
            value: None,
        }),
    }
}

fn busy(message: LdapMsg) -> LdapMsg {
    let mut res = result(LdapResultCode::Busy);
    res.message = "server busy: pool-wide in-flight limit".into();
    LdapMsg {
        msgid: message.msgid,
        op: error_response(message.op, res),
        ctrl: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tls_bind_rejects_invalid_exchanges_before_verification() {
        use LdapResultCode::{AuthMethodNotSupported, InappropriateAuthentication, ProtocolError};
        let server = Server::default();
        let bound = std::sync::RwLock::new(None);
        let registry = Arc::new(cancel::Registry::default());
        let name = "reader@example.test";
        let simple = |value: &str| LdapBindCred::Simple(value.into());
        for (version, dn, cred, expected) in [
            (3, "", simple(""), InappropriateAuthentication),
            (3, "", simple("x"), InappropriateAuthentication),
            (3, name, simple(""), InappropriateAuthentication),
            (3, name, LdapBindCred::Unsupported, AuthMethodNotSupported),
            (2, name, simple("x"), ProtocolError),
        ] {
            let request = LdapMsg {
                msgid: 1,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version,
                    dn: dn.into(),
                    cred,
                }),
                ctrl: vec![],
            };
            let replies = server.operation(request, true, &bound, &registry, "").await;
            assert_eq!(
                replies,
                [LdapMsg {
                    msgid: 1,
                    op: LdapOp::BindResponse(LdapBindResponse {
                        res: result(expected),
                        saslcreds: None,
                    }),
                    ctrl: vec![],
                }]
            );
        }
    }
}
