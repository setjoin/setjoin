//! Queue transport on the worker credential. See DOX.md for recovery boundaries.
use futures_util::{future::BoxFuture, stream::FuturesUnordered, StreamExt};
use setjoin_pg::{Type, WorkerPool};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{watch, Mutex},
};

pub const NAME: &str = "outbound-mail";
pub const INTERVAL: Duration = Duration::from_secs(10);
pub trait RawSource: Send + Sync {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}
/// Forwarded link preparation runs after raw loading and before DKIM. A failed
/// transform retains the original bytes.
pub trait ForwardTransform: Send + Sync {
    fn apply(&self, raw: &[u8]) -> Result<Vec<u8>, String>;
}
/// Resolver and socket boundaries; protocol decisions stay in this crate.
pub trait Network: Send + Sync {
    fn mx<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>>;
    fn connect<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<TcpStream, String>>;
}
pub mod arc_chain_validator;
pub mod connector_policy;
pub mod dane;
pub mod exchange_outbound_guard;
pub mod exchange_pipeline;
pub mod mta_sts_policy;
mod mtasts;
pub use mtasts::PolicyFetch;
mod lease;
mod network;
mod pqc_cache;
pub mod tls_connector_profile;
pub(crate) mod tlsrpt;
pub mod transport;
pub use network::SystemNetwork;
mod wire;
use lease::Lease;
pub use wire::Timeouts;
use wire::{Disposition, Failure, Reply, Session, UpgradeError};
struct Statements {
    db: WorkerPool,
}
impl Statements {
    fn new(db: WorkerPool) -> Self {
        Self { db }
    }
    async fn query(
        &self,
        sql: &str,
        params: &[setjoin_pg::Param<'_>],
    ) -> Result<Vec<setjoin_pg::Row>, String> {
        crate::worker_query(&self.db, sql, params).await
    }
    async fn execute(&self, sql: &str, params: &[setjoin_pg::Param<'_>]) -> Result<(), String> {
        self.query(sql, params).await.map(|_| ())
    }
}
struct Item {
    version: String,
    forward_unwrap: bool,
    requires_binarymime: bool,
    id: i64,
    from: String,
    recipients: Vec<String>,
    attempt: i32,
    mailbox: Option<i64>,
    pk: Option<i64>,
    received: Option<String>,
}
impl Item {
    fn read(row: setjoin_pg::Row) -> Option<Self> {
        Some(Self {
            version: row.try_get(1).ok()?,
            forward_unwrap: row.try_get(8).ok()?,
            requires_binarymime: row.try_get(9).ok()?,
            id: row.try_get(0).ok()?,
            from: row.try_get(2).ok()?,
            recipients: row.try_get(3).ok()?,
            attempt: row.try_get(4).ok()?,
            mailbox: row.try_get(5).ok()?,
            pk: row.try_get(6).ok()?,
            received: row.try_get(7).ok()?,
        })
    }
}
enum SettlementFailure {
    RolledBack(String),
    Unknown(String),
}

impl SettlementFailure {
    fn aborted(error: setjoin_pg::StatementFailure) -> Self {
        Self::RolledBack(format!(
            "db error (SQLSTATE {})",
            error.sqlstate.as_deref().unwrap_or("none")
        ))
    }
}

struct Recipient {
    address: String,
    host: String,
    code: i32,
    text: String,
    outcome: &'static str,
    tls: bool,
}
fn recipient(address: &str, host: &str, result: Result<Reply, Failure>) -> Recipient {
    let (code, text, outcome, tls) = match result {
        Ok(reply) => (reply.code, reply.text, "accepted", reply.tls),
        Err(failure) => {
            // Only an `Ok(Reply)` after DATA completion counts as accepted (#278).
            let outcome = match failure.code {
                400..=499 => "deferred",
                500..=599 => "rejected",
                _ => "error",
            };
            (
                failure.code,
                if failure.text.is_empty() {
                    failure.error
                } else {
                    failure.text
                },
                outcome,
                failure.tls,
            )
        }
    };
    Recipient {
        address: address.into(),
        host: host.into(),
        code,
        text,
        outcome,
        tls,
    }
}
#[derive(Clone, Copy)]
struct DeliveryTlsPolicy {
    require_tls: bool,
    skip_tls: bool,
    pqc_enabled: bool,
}

pub struct OutboundWorker {
    transport: Option<Arc<transport::TransportSecurity>>,
    transform: Option<Arc<dyn ForwardTransform>>,
    db: WorkerPool,
    blobs: Arc<dyn RawSource>,
    network: Arc<dyn Network>,
    hostname: String,
    pool: Mutex<HashMap<String, Vec<Session>>>,
    trust: Arc<dane::Trust>,
    timeouts: Timeouts,
    pqc_enabled: bool,
    pqc_cache: std::sync::Mutex<pqc_cache::PqcNegativeCache>,
    policy: Mutex<(Instant, TlsPolicy)>,
    permits: Arc<tokio::sync::Semaphore>,
}
impl OutboundWorker {
    pub fn new(
        db: WorkerPool,
        blobs: Arc<dyn RawSource>,
        network: Arc<dyn Network>,
        hostname: String,
    ) -> Self {
        let trust = Arc::new(dane::Trust::system());
        Self {
            transport: None,
            transform: None,
            trust,
            timeouts: Timeouts::default(),
            pqc_enabled: setjoin_tls::pqc_enabled(),
            pqc_cache: std::sync::Mutex::new(pqc_cache::PqcNegativeCache::new(
                pqc_cache::DEFAULT_TTL,
            )),
            policy: Mutex::new((Instant::now(), TlsPolicy::default())),
            permits: Arc::new(tokio::sync::Semaphore::new(20)),
            db,
            blobs,
            network,
            hostname,
            pool: Mutex::new(HashMap::new()),
        }
    }
    /// Startup requires an authoritative feature snapshot; cache preload itself
    /// is best-effort.
    pub async fn initialize_transport(&self) -> Result<(), String> {
        if let Some(security) = &self.transport {
            security.refresh().await?;
            security.initialize_cache().await;
        }
        Ok(())
    }
    pub async fn refresh_transport_features(&self) {
        if let Some(security) = &self.transport {
            let _ = security.refresh().await;
        }
    }
    pub fn with_transport_security(mut self, security: Arc<transport::TransportSecurity>) -> Self {
        self.transport = Some(security);
        self
    }
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }
    /// Override process-wide `TLS_PQC` for outbound `STARTTLS` sessions.
    pub fn with_pqc_enabled(mut self, enabled: bool) -> Self {
        self.pqc_enabled = enabled;
        self
    }
    /// Override the per-MX PQC negative-cache TTL (default 24h).
    pub fn with_pqc_cache_ttl(mut self, ttl: Duration) -> Self {
        self.pqc_cache
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .set_ttl(ttl);
        self
    }
    fn is_pqc_skipped(&self, host: &str) -> bool {
        self.pqc_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_skipped(host)
    }
    fn record_pqc_skip(&self, host: &str) {
        self.pqc_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(host);
    }
    pub fn with_forward_transform(mut self, transform: Arc<dyn ForwardTransform>) -> Self {
        self.transform = Some(transform);
        self
    }
    /// Replace the PKIX trust anchors (the default is the system store).
    pub fn with_tls_roots(
        mut self,
        anchors: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    ) -> Self {
        self.trust = Arc::new(dane::Trust::new(anchors));
        self
    }
    pub async fn close(&self) {
        self.pool.lock().await.clear()
    }
    async fn put(&self, host: &str, mut session: Session) {
        session.used = Instant::now();
        let mut pool = self.pool.lock().await;
        let sessions = pool.entry(host.to_owned()).or_default();
        if sessions.len() < 5 {
            sessions.push(session)
        }
    }
    async fn connect_and_ehlo(&self, host: &str) -> Result<(Session, bool), Failure> {
        let socket = tokio::time::timeout(self.timeouts.connect, self.network.connect(host))
            .await
            .map_err(|_| {
                format!(
                    "connect: dial tcp {}:25: i/o timeout",
                    host.trim_end_matches('.')
                )
            })?
            .map_err(|e| format!("connect: {e}"))?;
        let mut session = Session::new(socket, self.timeouts);
        let line = session.line().await.map_err(|e| format!("greeting: {e}"))?;
        if !line.starts_with("220") {
            return Err(format!("unexpected greeting: {line}").into());
        }
        let has_tls = session.ehlo(&self.hostname).await?;
        Ok((session, has_tls))
    }
    async fn deliver(
        &self,
        lease: &mut Lease<'_>,
        host: &str,
        to: &str,
        raw: &[u8],
        tls_policy: DeliveryTlsPolicy,
        policy: Option<Arc<dane::Policy>>,
    ) -> Result<Reply, Failure> {
        let dane_required = policy.is_some();
        let require_tls = tls_policy.require_tls || dane_required;
        let pooled = self
            .pool
            .lock()
            .await
            .get_mut(host)
            .and_then(Vec::pop)
            .filter(|s| s.used.elapsed().as_secs() < 60);
        if let Some(mut session) = pooled {
            session.rearm(self.timeouts);
            // A pooled session serves a DANE destination only if a TLSA record matched
            // its chain when it was established AND the current records still match
            // it (#500).
            let dane_ok = !dane_required
                || (session.tls
                    && session.dane
                    && session.dane_still_matches(host, &self.trust, policy.as_deref()));
            if (session.tls || !require_tls) && dane_ok && lease.io(session.reset()).await? {
                match lease.send(&mut session, host, to, raw).await {
                    Ok(reply) => {
                        self.put(host, session).await;
                        return Ok(reply);
                    }
                    Err(e) if e.disposition != Disposition::Retry => return Err(e),
                    Err(_) => {}
                }
            }
            self.pool.lock().await.remove(host);
        }
        let mut session = lease
            .io(self.open_session(host, tls_policy, policy))
            .await??;
        let reply = lease.send(&mut session, host, to, raw).await?;
        self.put(host, session).await;
        Ok(reply)
    }
    async fn open_session(
        &self,
        host: &str,
        tls_policy: DeliveryTlsPolicy,
        policy: Option<Arc<dane::Policy>>,
    ) -> Result<Session, Failure> {
        let dane_required = policy.is_some();
        let require_tls = tls_policy.require_tls || dane_required;
        let (mut session, has_tls) = self.connect_and_ehlo(host).await?;
        if has_tls && (!tls_policy.skip_tls || dane_required) {
            let use_pqc = self.pqc_enabled && tls_policy.pqc_enabled && !self.is_pqc_skipped(host);
            let (provider, hs_timeout) = if use_pqc {
                (
                    setjoin_tls::hybrid_client_provider(),
                    Some(self.timeouts.pqc_handshake),
                )
            } else {
                (setjoin_tls::classical_client_provider(), None)
            };
            match session
                .upgrade(
                    host,
                    &self.hostname,
                    self.trust.clone(),
                    policy.clone(),
                    provider,
                    hs_timeout,
                )
                .await
            {
                Ok(upgraded) => session = upgraded,
                Err(UpgradeError::Handshake {
                    fallback_eligible: true,
                    ..
                }) if use_pqc => {
                    // Connection #1 was dropped on upgrade failure. Retry at most
                    // once on a fresh TCP connection with classical-only KX; TLS
                    // is unconditionally mandatory on this retry regardless of
                    // `require_tls`.
                    let (retry_session, retry_has_tls) = self.connect_and_ehlo(host).await?;
                    if !retry_has_tls {
                        return Err(format!(
                            "TLS required but not offered by {host} (classical fallback)"
                        )
                        .into());
                    }
                    session = retry_session
                        .upgrade(
                            host,
                            &self.hostname,
                            self.trust.clone(),
                            policy,
                            setjoin_tls::classical_client_provider(),
                            None,
                        )
                        .await
                        .map_err(UpgradeError::into_failure)?;
                    self.record_pqc_skip(host);
                }
                Err(err) => return Err(err.into_failure()),
            }
        } else if require_tls {
            return Err(format!(
                "TLS required but not offered by {host} (MTA-STS enforce or DANE policy)"
            )
            .into());
        }
        Ok(session)
    }
    async fn recover(&self) -> Result<(), String> {
        let rows = crate::worker_query(
            &self.db,
            "SELECT public.smtp_outbound_recover(NULL,NULL,NULL,NULL)",
            &[],
        )
        .await?;
        match rows.as_slice() {
            [row] if row.try_get::<_, i32>(0).is_ok() => Ok(()),
            _ => Err("invalid outbound recovery result".into()),
        }
    }
    async fn pending(&self) -> Result<Vec<Item>, String> {
        self.refresh_transport_features().await;
        self.refresh_policy().await;
        let depth = crate::worker_query(
            &self.db,
            "SELECT COUNT(*) FROM outbound_queue WHERE status IN ('pending','deferred')",
            &[],
        )
        .await;
        if let Ok(rows) = depth {
            let depth = rows[0].get::<_, i64>(0);
            if depth > 1000 {
                eprintln!("outbound queue backlog depth={depth}");
                if let Err(err) = crate::worker_query(
                    &self.db,
                    "SELECT pg_notify('admin:alert', json_build_object('type','queue_backlog','depth',$1::bigint)::text)",
                    &[(&depth, Type::INT8)],
                )
                .await
                {
                    eprintln!("outbound-mail: backlog alert notify failed: {err}");
                }
            }
        }
        let rows = crate::worker_query(
            &self.db,
            "SELECT q.id,q.xmin::text,q.from_addr,q.rcpt_addrs,q.attempt_count,q.mailbox_id,q.message_pk,m.received_at::text,q.forward_unwrap_links,q.requires_binarymime FROM outbound_queue q LEFT JOIN messages m ON m.id=q.message_pk AND m.mailbox_id=q.mailbox_id WHERE q.status IN ('pending','deferred') AND q.next_attempt_at<=now() ORDER BY q.queued_at ASC LIMIT 10",
            &[],
        )
        .await?;
        rows.into_iter()
            .map(|row| Item::read(row).ok_or_else(|| "invalid outbound queue row".to_owned()))
            .collect()
    }
    pub async fn tick(&self) -> Result<(), String> {
        self.recover().await?;
        let items = self.pending().await?;
        let (_stop, shutdown) = watch::channel(false);
        let mut deliveries = FuturesUnordered::new();
        for item in items {
            let shutdown = shutdown.clone();
            deliveries.push(async move {
                let _permit = self.permits.acquire().await.map_err(|e| e.to_string())?;
                self.deliver_item(&Statements::new(self.db.clone()), item, shutdown)
                    .await;
                Ok::<_, String>(())
            })
        }
        let mut error = None;
        while let Some(result) = deliveries.next().await {
            if let Err(e) = result {
                error = Some(e)
            }
        }
        error.map_or(Ok(()), Err)
    }
    /// Wait for the first scheduled tick. Saturation blocks dispatch before
    /// another batch is selected, preserving its twenty-delivery bound.
    pub async fn run_until(self, stop: impl std::future::Future<Output = ()>) {
        let worker = Arc::new(self);
        let (cancel, shutdown) = watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        'running: loop {
            tokio::select! {
                biased;
                _ = &mut stop => break,
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(e)) = result {
                        eprintln!("outbound-mail: {e}");
                    }
                }
                _ = ticker.tick() => {
                    if let Err(error) = worker.recover().await {
                        eprintln!("outbound-mail: recovery failed: {error}");
                        continue;
                    }
                    let pending = tokio::select! {
                        biased;
                        _ = &mut stop => break 'running,
                        items = worker.pending() => items,
                    };
                    let items = match pending {
                        Ok(items) => items,
                        Err(e) => {
                            eprintln!("outbound-mail: {e}");
                            continue;
                        }
                    };
                    for item in items {
                        let permit = tokio::select! {
                            biased;
                            _ = &mut stop => break 'running,
                            permit = worker.permits.clone().acquire_owned() => permit,
                        };
                        let Ok(permit) = permit else { break 'running };
                        let worker = worker.clone();
                        let shutdown = shutdown.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            worker.deliver_item(&Statements::new(worker.db.clone()), item, shutdown).await;
                        });
                    }
                }
            }
        }
        cancel.send_replace(true);
        while let Some(result) = tasks.join_next().await {
            if let Err(e) = result {
                eprintln!("outbound-mail: {e}");
            }
        }
        worker.close().await;
    }
    async fn refresh_policy(&self) {
        let mut cached = self.policy.lock().await;
        if Instant::now() < cached.0 {
            return;
        }
        if let Ok(rows) = crate::worker_query(
                &self.db,
                "SELECT key, value::text FROM system_config WHERE key IN ('outbound_tls_enforce_domains','outbound_tls_skip_domains','outbound_tls_global_mode','outbound_tls_pqc_enabled')",
                &[],
            )
            .await
        {
            let mut policy = TlsPolicy::default();
            for row in rows {
                let (Ok(key), Ok(raw)) = (row.try_get::<_, String>(0), row.try_get::<_, String>(1))
                else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    continue;
                };
                match key.as_str() {
                    "outbound_tls_enforce_domains" => policy.enforce = parse_domain_list(&value),
                    "outbound_tls_skip_domains" => policy.skip = parse_domain_list(&value),
                    "outbound_tls_global_mode" => {
                        if let serde_json::Value::String(mode) = value {
                            policy.global = mode == "enforce";
                        }
                    }
                    "outbound_tls_pqc_enabled" => {
                        if let serde_json::Value::Bool(enabled) = value {
                            policy.pqc_enabled = enabled;
                        }
                    }
                    _ => {}
                }
            }
            cached.1 = policy;
            cached.0 = Instant::now() + Duration::from_secs(300);
        }
    }
    async fn claim(
        &self,
        connection: &Statements,
        item: &mut Item,
    ) -> Result<Option<String>, String> {
        let rows = connection
            .query(
                "SELECT raw_ref,claim FROM public.smtp_outbound_claim($1,$2,$3,$4)",
                &[
                    (&item.id, Type::INT8),
                    (&item.mailbox, Type::INT8),
                    (&item.attempt, Type::INT4),
                    (&item.version, Type::TEXT),
                ],
            )
            .await
            .map_err(|e| format!("failed to read raw_ref: {e}"))?;
        let row = match rows.as_slice() {
            [] => return Ok(None), // A concurrent tick or operator owns it.
            [row] => row,
            _ => return Err("invalid outbound claim result".into()),
        };
        item.version = row.try_get(1).map_err(|e| format!("invalid claim: {e}"))?;
        let raw: String = row
            .try_get(0)
            .map_err(|e| format!("invalid raw_ref: {e}"))?;
        Ok(Some(raw))
    }
    async fn raw(&self, raw: String) -> Result<Vec<u8>, String> {
        if raw.is_empty() {
            return Err("failed to read raw_ref: empty raw_ref".into());
        }
        if raw.contains(['\r', '\n']) {
            return Ok(raw.into_bytes());
        }
        self.blobs
            .get(&raw)
            .await
            .map_err(|e| format!("failed to read blob content: {e}"))
    }
    async fn deliver_item(
        &self,
        connection: &Statements,
        mut item: Item,
        shutdown: watch::Receiver<bool>,
    ) {
        if *shutdown.borrow() {
            return;
        }
        let raw_ref = match self.claim(connection, &mut item).await {
            Ok(Some(raw)) => raw,
            Ok(None) => return,
            Err(error) => {
                self.failed(connection, &item, &error).await;
                return;
            }
        };
        let item = &item;
        let mut lease = Lease::new(item, connection, shutdown);
        let raw = match lease.io(self.raw(raw_ref)).await {
            Ok(Ok(raw)) => raw,
            Ok(Err(error)) => {
                self.failed(connection, item, &error).await;
                return;
            }
            Err(_) => return lease.release().await,
        };
        let raw = if item.forward_unwrap {
            self.transform
                .as_ref()
                .and_then(|transform| transform.apply(&raw).ok())
                .unwrap_or(raw)
        } else {
            raw
        };
        let raw = crate::message::strip_bcc_headers(&raw);
        let Ok(raw) = lease
            .io(crate::mail_auth::sign_outbound(
                &self.db,
                &item.from,
                &raw,
                item.forward_unwrap,
            ))
            .await
        else {
            return lease.release().await;
        };
        let Ok((results, last_error)) = self.recipients(&mut lease, item, &raw).await else {
            return lease.release().await;
        };
        for r in &results {
            if let (Some(mailbox), Some(pk), Some(received)) = (
                item.mailbox,
                item.pk.filter(|p| *p != 0),
                item.received.as_ref(),
            ) {
                let host = if r.host.is_empty() {
                    None
                } else {
                    Some(&r.host)
                };
                let smtp_code = if r.code == 0 { None } else { Some(r.code) };
                let text = if r.text.is_empty() {
                    None
                } else {
                    Some(&r.text)
                };
                let attempt = i64::from(item.attempt) + 1;
                // This history is best effort. A slow inspector must not
                // outlive its owning claim or delay shutdown indefinitely.
                let logged = lease.io(connection.execute(
                    "INSERT INTO delivery_attempts(message_pk,received_at,mailbox_id,recipient_email,\
                         mx_host,attempt_number,smtp_code,smtp_text,outcome,tls) \
                     SELECT q.message_pk,$2::timestamptz,q.mailbox_id,$4,$5,$6::integer,$7,$8,$9,$10 \
                       FROM public.outbound_queue q JOIN public.smtp_outbound_claims c \
                         ON c.queue_id=q.id AND c.mailbox_id=q.mailbox_id AND c.attempt=q.attempt_count \
                      WHERE q.id=$11 AND q.mailbox_id=$3 AND q.message_pk=$1 AND q.status='sending' \
                        AND q.attempt_count=$6-1 AND c.token::text=$12 AND c.lease_until>clock_timestamp()",
                    &[
                        (&pk, Type::INT8),
                        (received, Type::TEXT),
                        (&mailbox, Type::INT8),
                        (&r.address, Type::TEXT),
                        (&host, Type::TEXT),
                        (&attempt, Type::INT8),
                        (&smtp_code, Type::INT4),
                        (&text, Type::TEXT),
                        (&r.outcome, Type::TEXT),
                        (&r.tls, Type::BOOL),
                        (&item.id, Type::INT8),
                        (&item.version, Type::TEXT),
                    ],
                )).await;
                if logged.is_err() {
                    break;
                }
            }
        }
        let Some(first) = results.iter().find(|r| r.outcome == "accepted") else {
            self.failed(
                connection,
                item,
                &format!("all recipients failed: {last_error}"),
            )
            .await;
            return;
        };
        let mut accepted = results
            .iter()
            .map(|r| r.outcome == "accepted")
            .collect::<Vec<_>>();
        // A pending final reply stops the envelope, including all later slots.
        accepted.resize(item.recipients.len(), false);
        let failed = accepted.iter().filter(|ok| !**ok).count();
        let error = (failed > 0).then(|| {
            format!(
                "partial delivery ({failed}/{} failed): {last_error}",
                accepted.len()
            )
        });
        // The terminal local write must retain every accepted position for a
        // partial delivery. A blanket deferral would resend those recipients.
        let attempts = if failed > 0 { 3 } else { 2 };
        for attempt in 0..attempts {
            match self
                .settle(item, &accepted, &first.host, error.as_deref())
                .await
            {
                Ok(()) => return,
                Err(SettlementFailure::Unknown(operation)) => {
                    eprintln!(
                        "outbound-mail: settlement unknown for queue id={}, operation={operation}",
                        item.id
                    );
                    return;
                }
                Err(SettlementFailure::RolledBack(reason)) if attempt + 1 < attempts => {
                    eprintln!(
                        "outbound-mail: retrying local settlement for queue id={}: {reason}",
                        item.id
                    );
                }
                Err(SettlementFailure::RolledBack(reason)) => {
                    eprintln!(
                        "outbound-mail: settlement failed for queue id={}: {reason}",
                        item.id
                    );
                    // Never turn remote acceptance into a blanket deferral.
                    // Recovery will consume the durable decisions locally.
                    return;
                }
            }
        }
    }

    async fn settle(
        &self,
        item: &Item,
        accepted: &[bool],
        first_host: &str,
        error: Option<&str>,
    ) -> Result<(), SettlementFailure> {
        use SettlementFailure::{RolledBack, Unknown};

        let mut tx = self
            .db
            .begin_read_write_bounded(Duration::from_secs(30))
            .await
            .map_err(SettlementFailure::aborted)?;
        let rows = tx
            .query(
                "SELECT public.smtp_outbound_settle($1,$2,$3,$4,$5,$6,$7)::text",
                &[
                    (&item.id, Type::INT8),
                    (&item.mailbox, Type::INT8),
                    (&item.attempt, Type::INT4),
                    (&item.version, Type::TEXT),
                    (&accepted, Type::BOOL_ARRAY),
                    (&first_host, Type::TEXT),
                    (&error, Type::TEXT),
                ],
            )
            .await;
        let rows = match rows {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(SettlementFailure::aborted(e));
            }
        };
        let operation = match rows.as_slice() {
            [row] => row.try_get::<_, Option<String>>(0).ok(),
            _ => None,
        };
        let operation = match operation {
            Some(Some(id)) => id,
            Some(None) => {
                let _ = tx.rollback().await;
                return Ok(()); // Superseded claim.
            }
            None => {
                let _ = tx.rollback().await;
                return Err(RolledBack("invalid settlement result".into()));
            }
        };
        if let Err(error) = tx.commit().await {
            if setjoin_pg::commit_failure_observation(error.sqlstate.as_deref())
                == setjoin_contracts::command::CommitObservation::RolledBack
            {
                return Err(SettlementFailure::aborted(error));
            }
            match self.settlement_committed(item, &operation).await {
                Some(true) => {}
                Some(false) => return Err(SettlementFailure::aborted(error)),
                None => return Err(Unknown(operation)),
            }
        }
        Ok(())
    }

    /// A lost COMMIT cannot authorize retry. Wait for the prior queue writer
    /// on a fresh lease, then read its receipt in a new READ COMMITTED snapshot.
    /// Absence proves rollback only while the very same claim is still live.
    async fn settlement_committed(&self, item: &Item, operation: &str) -> Option<bool> {
        let mut tx = self
            .db
            .begin_read_committed_write_bounded(Duration::from_secs(30))
            .await
            .ok()?;
        let resolution = async {
            let rows = tx
                .query(
                    "SELECT id FROM public.outbound_queue \
                     WHERE id=$1 AND mailbox_id IS NOT DISTINCT FROM $2 FOR UPDATE",
                    &[
                        (&item.id, Type::INT8),
                        (&item.mailbox, Type::INT8),
                    ],
                )
                .await
                .ok()?;
            let [claim] = rows.as_slice() else {
                return None;
            };
            if claim.try_get::<_, i64>(0).ok()? != item.id {
                return None;
            }
            let rows = tx
                .query(
                    "SELECT EXISTS (SELECT FROM public.rust_operation_receipts \
                    WHERE operation_id=$1::text::uuid AND family='smtp' AND command='outbound'), \
                    EXISTS (SELECT FROM public.outbound_queue q JOIN public.smtp_outbound_claims c \
                    ON c.queue_id=q.id AND c.mailbox_id IS NOT DISTINCT FROM q.mailbox_id \
                    AND c.attempt=q.attempt_count WHERE q.id=$2 AND q.mailbox_id IS NOT DISTINCT FROM $3 \
                    AND q.status='sending' AND q.attempt_count=$4 AND c.token::text=$5 \
                    AND c.lease_until>clock_timestamp())",
                    &[
                        (&operation, Type::TEXT),
                        (&item.id, Type::INT8),
                        (&item.mailbox, Type::INT8),
                        (&item.attempt, Type::INT4),
                        (&item.version, Type::TEXT),
                    ],
                )
                .await
                .ok()?;
            let [receipt] = rows.as_slice() else {
                return None;
            };
            let committed: bool = receipt.try_get(0).ok()?;
            let same_claim: bool = receipt.try_get(1).ok()?;
            (committed != same_claim).then_some(committed)
        }
        .await;
        tx.rollback().await.ok()?;
        resolution
    }

    async fn recipients(
        &self,
        lease: &mut Lease<'_>,
        item: &Item,
        raw: &[u8],
    ) -> Result<(Vec<Recipient>, String), Failure> {
        let mut results = vec![];
        let mut last_error = String::new();
        for (position, address) in (1_i32..).zip(&item.recipients) {
            lease.position = position;
            let domain = address.rsplit_once('@').map_or("", |(_, d)| d);
            if domain.is_empty() {
                last_error = format!("invalid recipient address: {address}");
                results.push(recipient(address, "", Err(last_error.clone().into())));
                continue;
            }
            let hosts = lease.io(self.network.mx(domain)).await?.unwrap_or_default();
            if hosts.is_empty() {
                last_error = format!("MX lookup failed for {domain}");
                results.push(recipient(address, "", Err(last_error.clone().into())));
                continue;
            }
            let mut final_result = Err(Failure::from(String::new()));
            let mut final_host = String::new();
            let (require_tls, skip_tls, policy_pqc_enabled) = {
                let guard = self.policy.lock().await;
                let (req, skip) = guard.1.resolve(domain);
                (req, skip, guard.1.pqc_enabled)
            };
            let mta_policy = if let Some(security) = &self.transport {
                lease.io(security.mta_policy(domain)).await?
            } else {
                None
            };
            let report_uri = if let Some(security) = &self.transport {
                lease.io(security.report_uri(domain)).await?
            } else {
                String::new()
            };
            let mta_enforce = mta_policy.as_ref().is_some_and(|p| p.mode == "enforce");
            let delivery_policy = DeliveryTlsPolicy {
                require_tls: require_tls || mta_enforce,
                skip_tls,
                pqc_enabled: policy_pqc_enabled,
            };
            let mut recipient_error = String::new();
            for host in hosts {
                final_host = host;
                if mta_enforce && mta_policy.as_ref().is_some_and(|p| !p.matches(&final_host)) {
                    recipient_error =
                        format!("MTA-STS enforce: MX {final_host} not in policy for {domain}");
                    final_result = Err(recipient_error.clone().into());
                    continue;
                }
                let lookup = if let Some(security) = &self.transport {
                    lease.io(security.dane_policy(&final_host)).await?
                } else {
                    Ok(None)
                };
                let (attempt, tlsa) = match lookup {
                    Ok(policy) => {
                        let (verifier, lines) = policy.unzip();
                        let result = self
                            .deliver(lease, &final_host, address, raw, delivery_policy, verifier)
                            .await;
                        (result, lines)
                    }
                    // A resolver failure is an attempted MX, eligible for fallback.
                    Err(error) => (Err(error.into()), None),
                };
                final_result = match attempt {
                    Err(e) if e.disposition == Disposition::Interrupted => return Err(e),
                    result => result,
                };
                if let Some(security) = &self.transport {
                    // An SMTP 4xx/5xx refusal after a successful TLS handshake is a
                    // mail-layer rejection, not a TLS failure (#282 item 11).
                    let tls_error = match &final_result {
                        Ok(_) => None,
                        Err(e) if e.tls && e.code >= 400 => None,
                        Err(e) => Some(e.error.as_str()),
                    };
                    lease
                        .io(security.record_session(
                            domain,
                            &final_host,
                            &report_uri,
                            tls_error,
                            tlsa,
                            mta_policy.as_ref(),
                        ))
                        .await?;
                }
                match &final_result {
                    Ok(_) => break,
                    Err(e) => {
                        recipient_error = format!("delivery to {address} failed: {}", e.error);
                        if e.disposition == Disposition::Uncertain {
                            break;
                        }
                    }
                }
            }
            if final_result.is_err() {
                last_error = recipient_error;
            }
            let uncertain =
                matches!(&final_result, Err(e) if e.disposition == Disposition::Uncertain);
            results.push(recipient(address, &final_host, final_result));
            if uncertain {
                break;
            }
        }
        Ok((results, last_error))
    }
    async fn failed(&self, connection: &Statements, item: &Item, error: &str) {
        // No confirmed recipient means no acceptance receipt. An unresolved
        // transfer still holds the envelope instead of deferring or bouncing.
        let accepted = vec![false; item.recipients.len()];
        if connection
            .execute(
                "SELECT public.smtp_outbound_settle($1,$2,$3,$4,$5,NULL,$6)",
                &[
                    (&item.id, Type::INT8),
                    (&item.mailbox, Type::INT8),
                    (&item.attempt, Type::INT4),
                    (&item.version, Type::TEXT),
                    (&accepted, Type::BOOL_ARRAY),
                    (&error, Type::TEXT),
                ],
            )
            .await
            .is_err()
        {
            eprintln!("outbound-mail: could not defer queue id={}", item.id);
        }
    }
}

fn parse_domain_list(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        serde_json::Value::String(encoded) => serde_json::from_str(encoded).unwrap_or_default(),
        _ => Vec::new(),
    }
}

struct TlsPolicy {
    enforce: Vec<String>,
    skip: Vec<String>,
    global: bool,
    pub pqc_enabled: bool,
}
impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            enforce: Vec::new(),
            skip: Vec::new(),
            global: false,
            pqc_enabled: true,
        }
    }
}
impl TlsPolicy {
    fn resolve(&self, domain: &str) -> (bool, bool) {
        if self.enforce.iter().any(|v| v.eq_ignore_ascii_case(domain)) {
            (true, false)
        } else if self.skip.iter().any(|v| v.eq_ignore_ascii_case(domain)) {
            (false, true)
        } else {
            (self.global, false)
        }
    }
}
