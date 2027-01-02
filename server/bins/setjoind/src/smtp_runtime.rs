//! SMTP accepts systemd sockets named smtp (25), smtps (implicit TLS) and submission (587).
//!
//! Startup checks the following requirements before a listener can accept connections.
//! - Submission needs the shared threat gate (#420) and the webhook dispatcher;
//!   there is no allow-all gate to pass instead.
//! - `smtps` needs a certificate pair; submission needs one unless it listens on
//!   loopback (Go's `config.Validate`). Plain `smtp` has no STARTTLS, as in Go.
//!
//! Settings include `DB_DSN`, `DB_WORKER_DSN`
//! (cross-tenant delivery/send runs on the worker credential, like Go's
//! `workerPool`), `DB_DIRECT_DSN`, the certificate pair `SMTP_TLS_CERT_FILE` /
//! `SMTP_TLS_KEY_FILE` (fallback `TLS_CERT_FILE`/`TLS_KEY_FILE`),
//! `SMTP_INBOUND_MAX_CONNS` (200), `SMTP_SUBMISSION_MAX_CONNS` (200),
//! `SMTP_PER_USER_MAX_CONNS` (5), `SMTP_INBOUND_TLS_ENFORCE`, the S3 settings, and the
//! pre-derived link-protect keys `SMTP_LINK_PROTECT_KEY`, `SMTP_LINK_PROTECT_KEY_PREVIOUS`,
//! `SMTP_LINK_PROTECT_VERSION` (never the master `JWT_SECRET`).
use crate::blob_store::{ObjectStore, S3Store};
use futures_util::future::BoxFuture;
use setjoin_smtp::{
    mail_auth::{Dns, Features, MailAuth, SystemDns},
    runtime_guard_chain::{Admission, Data, Denial, SmtpRuntimeGuardChain},
    smtp_pipelining_sync_ban_guard as pipeline,
    submission::Flags,
    EwsApproverKeys, RawBlobs, Server, Submission,
};
use setjoin_threat::{registry::ProtocolSessionRegistry, Gate, ThreatGate};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

/// Host bindings shared by every activated SMTP listener.
#[derive(Default)]
pub struct ListenerServices {
    pub shared_tx: Option<setjoin_authz::principals::TxFactory>,
    /// Resolve each locked target independently of receipt and request data.
    pub ews_approver_keys: Option<Arc<dyn EwsApproverKeys>>,
    pub(crate) blobs: Option<Arc<dyn RawBlobs>>,
    pub(crate) dns: Option<Arc<dyn Dns>>,
}

#[cfg(any(test, feature = "route-tests"))]
impl ListenerServices {
    /// Exercise real sockets and transactions without external DNS or S3.
    pub fn with_test_io(mut self, blobs: Arc<dyn RawBlobs>, dns: Arc<dyn Dns>) -> Self {
        self.blobs = Some(blobs);
        self.dns = Some(dns);
        self
    }
}

pub struct SmtpRuntime {
    inbound: Vec<(Arc<Server>, TcpListener)>,
    submission: Option<(Arc<Submission>, TcpListener)>,
    registry: Arc<ProtocolSessionRegistry>,
    revocations: Arc<setjoin_authz::session_denylist::SessionDenylist>,
    direct: String,
    listen_hub: Option<setjoin_pg::ListenHub>,
    gate: Arc<Gate>,
}

/// Live `feature_toggles` through the shared gate's authoritative snapshot.
pub struct GateFlags(pub Arc<Gate>);
impl Flags for GateFlags {
    fn enabled(&self, key: &str) -> bool {
        self.0.enabled(key)
    }
    fn protocol_enabled(&self, key: &str) -> bool {
        self.0.enabled(key)
    }
}

/// V026 keeps SMTP keys typed and shares a bare key for current and historical
/// DNs. Only the directory codec may turn a wire address into a DN.
fn recipient_proxy_key(address: &str) -> Option<String> {
    use setjoin_directory_sync::proxy_addresses::decode_imceaex;

    if address
        .get(.."IMCEAEX-".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("IMCEAEX-"))
    {
        let (dn, _) = decode_imceaex(address).ok()?;
        Some(dn.to_ascii_lowercase())
    } else {
        Some(format!("smtp:{}", address.to_ascii_lowercase()))
    }
}

/// Inbound raw messages go to the content-addressed object store under their
/// reducer-referenced key before the delivery transaction (Go `rawBlobPutter`).
pub struct MessageBlobs(pub S3Store);
impl RawBlobs for MessageBlobs {
    fn put<'a>(&'a self, key: &'a str, data: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.put(key, data, "message/rfc822").await })
    }
    fn exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move { self.0.stat_size(key).await.map(|s| s.is_some()) })
    }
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

fn boolean(get: &dyn Fn(&str) -> Option<String>, var: &str) -> Result<bool, String> {
    match get(var).as_deref().map(str::trim) {
        None | Some("") | Some("false") | Some("0") => Ok(false),
        Some("true") | Some("1") => Ok(true),
        Some(_) => Err(format!("{var} must be true/false or 1/0")),
    }
}

fn parse_duration_text(raw: &str) -> Option<std::time::Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut rest = s;
    let mut total_nanos: u128 = 0;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let (num_str, after_num) = rest.split_at(num_end);
        if num_str.is_empty() {
            return None;
        }
        let unit_end = after_num
            .find(|c: char| c.is_ascii_digit() || c.is_whitespace())
            .unwrap_or(after_num.len());
        let (unit, tail) = after_num.split_at(unit_end);
        let unit_ns: u128 = match unit {
            "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => 1,
            "us" | "µs" | "μs" | "usec" | "usecs" | "microsecond" | "microseconds" => 1_000,
            "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => 1_000_000,
            "s" | "sec" | "secs" | "second" | "seconds" => 1_000_000_000,
            "m" | "min" | "mins" | "minute" | "minutes" => 60 * 1_000_000_000,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3600 * 1_000_000_000,
            "d" | "day" | "days" => 86_400 * 1_000_000_000,
            "w" | "wk" | "wks" | "week" | "weeks" => 7 * 86_400 * 1_000_000_000,
            _ => return None,
        };
        let nanos = if let Some((whole, frac)) = num_str.split_once('.') {
            if frac.contains('.') || (whole.is_empty() && frac.is_empty()) {
                return None;
            }
            let w: u128 = if whole.is_empty() {
                0
            } else {
                whole.parse().ok()?
            };
            let mut frac_ns: u128 = 0;
            // Carry fractional digits from the right before rounding down to nanoseconds.
            for b in frac.bytes().rev() {
                if !b.is_ascii_digit() {
                    return None;
                }
                frac_ns = (u128::from(b - b'0') * unit_ns + frac_ns) / 10;
            }
            w.checked_mul(unit_ns)?.checked_add(frac_ns)?
        } else {
            num_str.parse::<u128>().ok()?.checked_mul(unit_ns)?
        };
        total_nanos = total_nanos.checked_add(nanos)?;
        rest = tail.trim_start();
    }
    let secs = u64::try_from(total_nanos / 1_000_000_000).ok()?;
    let subsec_nanos = (total_nanos % 1_000_000_000) as u32;
    Some(std::time::Duration::new(secs, subsec_nanos))
}

fn inbound_config(
    get: &dyn Fn(&str) -> Option<String>,
    cache: Arc<setjoin_mail_security::smime::trust::TrustCache>,
) -> Result<setjoin_smtp::inbound::Config, String> {
    let csv = |key: &str, default: &str| {
        get(key)
            .unwrap_or_else(|| default.to_owned())
            .split(',')
            .map(|v| v.trim().to_owned())
            .collect::<Vec<_>>()
    };
    let duration = |key: &str, default: &str| -> Result<std::time::Duration, String> {
        let value = get(key)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_owned());
        if value == "0"
            || value
                .strip_prefix('-')
                .is_some_and(|v| parse_duration_text(v).is_some())
        {
            return Ok(std::time::Duration::ZERO);
        }
        parse_duration_text(&value)
            .or_else(|| parse_duration_text(default))
            .ok_or_else(|| format!("{key}: invalid duration"))
    };
    // SMTP only signs with the already-derived link-protect key; the master JWT_SECRET
    // is never read here and is not rendered into smtp.env.
    let links = crate::link_protect::TokenKeys::from_derived_env(get)?;
    let fail = get("SANDBOX_FAIL_MODE")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "closed".into());
    if !matches!(fail.as_str(), "open" | "closed") {
        return Err("SANDBOX_FAIL_MODE must be open or closed".into());
    }
    let sandbox = if boolean(get, "SANDBOX_ENABLED")? {
        get("SANDBOX_CAPE_URL")
            .filter(|s| !s.is_empty())
            .map(|url| -> Result<_, String> {
                Ok(setjoin_smtp::inbound::SandboxConfig {
                    url,
                    api_key: get("SANDBOX_CAPE_API_KEY").unwrap_or_default(),
                    timeout: duration("SANDBOX_TIMEOUT", "120s")?,
                    fail_closed: fail == "closed",
                })
            })
            .transpose()?
    } else {
        None
    };
    let host = get("HOSTNAME")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "localhost".into());
    let threshold = get("ANTIPHISH_NAME_THRESHOLD")
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.85);
    Ok(setjoin_smtp::inbound::Config {
        anti_phish: true,
        clamav_addr: get("CLAMAV_ADDR").filter(|s| !s.is_empty()),
        sandbox,
        links: links.map(|k| setjoin_smtp::inbound::LinkConfig {
            key: k.current_key().to_vec(),
            version: k.version,
            clock_unix: None,
        }),
        trust_cache: cache,
        internal_domains: {
            let configured = get("INTERNAL_DOMAINS").unwrap_or_else(|| "localhost".into());
            let configured = if configured == "localhost" {
                host
            } else {
                configured
            };
            configured.split(',').map(|v| v.trim().to_owned()).collect()
        },
        protected_domains: csv("PROTECTED_DOMAINS", ""),
        name_threshold: threshold,
        user_cache_ttl: duration("ANTIPHISH_USER_CACHE_TTL", "5m")?,
    })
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
        pick("SMTP_TLS_CERT_FILE", "TLS_CERT_FILE")
            .or_else(|| get("TLS_CERT").filter(|v| !v.is_empty())),
        pick("SMTP_TLS_KEY_FILE", "TLS_KEY_FILE")
            .or_else(|| get("TLS_KEY").filter(|v| !v.is_empty())),
    ) {
        (Some(cert), Some(key)) => Ok(Some((cert.into(), key.into()))),
        (None, None) => Ok(None),
        _ => Err("SMTP TLS needs both a certificate and a key file".into()),
    }
}

/// Which transports need the shared security policy for these listeners.
pub fn active_protocols(inbound: bool, implicit: bool, submission: bool) -> Vec<&'static str> {
    let mut names = Vec::new();
    if inbound || implicit {
        names.push("smtp");
    }
    if submission {
        names.push("submission");
    }
    names
}

/// Build the listeners from the sockets systemd handed over. `None` when none
/// were passed (Go still owns SMTP).
#[allow(clippy::too_many_arguments)]
pub fn start(
    inbound: Option<TcpListener>,
    implicit: Option<TcpListener>,
    submission: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<Gate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
) -> Result<Option<SmtpRuntime>, String> {
    let cache = Arc::new(setjoin_mail_security::smime::trust::TrustCache::new());
    // Standalone callers have no invalidation listener: never retain stale trust.
    cache.set_cached(false);
    start_with_trust_cache(inbound, implicit, submission, get, gate, webhooks, cache)
}

/// Production shares this cache with its process-local config listener.
#[allow(clippy::too_many_arguments)]
pub fn start_with_trust_cache(
    inbound: Option<TcpListener>,
    implicit: Option<TcpListener>,
    submission: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<Gate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
    cache: Arc<setjoin_mail_security::smime::trust::TrustCache>,
) -> Result<Option<SmtpRuntime>, String> {
    start_with_trust_cache_and_tx(
        inbound, implicit, submission, get, gate, webhooks, cache, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_with_trust_cache_and_tx(
    inbound: Option<TcpListener>,
    implicit: Option<TcpListener>,
    submission: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<Gate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
    cache: Arc<setjoin_mail_security::smime::trust::TrustCache>,
    shared_tx: Option<setjoin_authz::principals::TxFactory>,
) -> Result<Option<SmtpRuntime>, String> {
    start_with_services(
        inbound,
        implicit,
        submission,
        get,
        gate,
        webhooks,
        cache,
        ListenerServices {
            shared_tx,
            ..Default::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_with_services(
    inbound: Option<TcpListener>,
    implicit: Option<TcpListener>,
    submission: Option<TcpListener>,
    get: &dyn Fn(&str) -> Option<String>,
    gate: Option<Arc<Gate>>,
    webhooks: Option<crate::webhook::Dispatcher>,
    cache: Arc<setjoin_mail_security::smime::trust::TrustCache>,
    services: ListenerServices,
) -> Result<Option<SmtpRuntime>, String> {
    if inbound.is_none() && implicit.is_none() && submission.is_none() {
        return Ok(None);
    }
    let Some(webhooks) = webhooks else {
        return Err(
            "SMTP activation refused: the webhook dispatcher is not wired; Rust SMTP would drop mail.received/mail.sent/auth events"
                .into(),
        );
    };
    let Some(gate) = gate else {
        return Err(
            "SMTP activation refused: the shared flag/threat gate (#420) is not wired".into(),
        );
    };
    // Keep systemd-passed listeners bound so live feature.smtp_inbound /
    // feature.smtp_submission toggle transitions (OFF <-> ON) take effect
    // without restart; disabled listeners close accepted sockets with 0 bytes (#762).
    if !gate.enabled("feature.smtp_inbound") {
        eprintln!("SMTP inbound currently disabled by feature toggle (bound for live reload)");
    }
    if !gate.enabled("feature.smtp_submission") {
        eprintln!("SMTP submission currently disabled by feature toggle (bound for live reload)");
    }
    let dsn = get("DB_DSN")
        .filter(|v| !v.is_empty())
        .ok_or("DB_DSN is required for SMTP")?;
    let worker_dsn = get("DB_WORKER_DSN");
    let db = setjoin_pg::WorkerPool::from_dsn(worker_dsn.as_deref().unwrap_or_default(), 8)
        .map_err(|e| e.0)?
        .with_audit_keys(
            get("DB_ENCRYPTION_KEY").unwrap_or_default(),
            get("AUDIT_HMAC_KEY").unwrap_or_default(),
        );
    let direct = get("DB_DIRECT_DSN")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| dsn.clone());
    let pair = certificate_pair(get)?;
    let flags: Arc<dyn Flags> = Arc::new(GateFlags(gate.clone()));
    let inbound_max: usize = number(get, "SMTP_INBOUND_MAX_CONNS", 200)?;
    let submission_max: usize = number(get, "SMTP_SUBMISSION_MAX_CONNS", 200)?;
    let per_user: i64 = number(get, "SMTP_PER_USER_MAX_CONNS", 5)?;
    let enforce = boolean(get, "SMTP_INBOUND_TLS_ENFORCE")?;
    let blobs: Arc<dyn RawBlobs> = match services.blobs {
        Some(blobs) => blobs,
        None => Arc::new(MessageBlobs(S3Store::from_env()?)),
    };
    let registry = Arc::new(ProtocolSessionRegistry::default());
    let revocations = Arc::new(setjoin_authz::session_denylist::SessionDenylist::new(
        db.admin_pool(),
    ));
    revocations.attach_protocol(registry.clone());
    let dns: Arc<dyn Dns> = match services.dns {
        Some(dns) => dns,
        None => Arc::new(SystemDns::new()?),
    };
    let pipeline = inbound_config(get, cache)?;
    let inbound_server = || -> Server {
        let server = Server::new()
            .with_database(db.clone())
            .with_recipient_proxy_routing(recipient_proxy_key)
            .with_spam_store(Arc::new(
                setjoin_spam::Store::new(Arc::new(setjoin_smtp::SpamModelPool(db.clone())))
                    .with_stats(setjoin_spam::process_stats()),
            ))
            .with_mail_auth(MailAuth::new(Features::default(), dns.clone()))
            .with_flags(flags.clone())
            .with_inbound_config(pipeline.clone())
            .with_delivery_events(Arc::new(crate::smtp_events::DeliveryEvents(
                webhooks.clone(),
            )))
            .with_blob_store(blobs.clone())
            .with_max_connections(inbound_max)
            .with_tls_enforce(enforce);
        match &services.ews_approver_keys {
            Some(keys) => server.with_ews_approver_keys(keys.clone()),
            None => server,
        }
    };
    let mut inbound_listeners = Vec::new();
    if let Some(socket) = inbound {
        let mut srv = inbound_server();
        // #309 item 3: offer opportunistic STARTTLS on :25 when a TLS cert pair is configured.
        if let Some((cert, key)) = pair.clone() {
            srv = srv.with_starttls_files(cert, key)?;
        }
        inbound_listeners.push((Arc::new(srv), socket));
    }
    if let Some(socket) = implicit {
        let Some((cert, key)) = pair.clone() else {
            return Err(
                "smtps socket is activated but no TLS certificate pair is configured".into(),
            );
        };
        inbound_listeners.push((
            Arc::new(inbound_server().with_tls_files(cert, key)?),
            socket,
        ));
    }
    let mut msa = None;
    if let Some(socket) = submission {
        let addr = socket
            .local_addr()
            .map_err(|e| format!("submission socket address: {e}"))?;
        if pair.is_none() && !addr.ip().is_loopback() {
            return Err(format!(
                "submission listener {addr} is beyond loopback and has no TLS certificate pair"
            ));
        }
        let tx_factory = match services.shared_tx {
            Some(tx) => tx,
            None => {
                let mut app_pool = setjoin_pg::AppPool::from_dsn(&dsn, 8)
                    .map_err(|e| format!("SMTP submission DB_DSN: {e}"))?;
                let enc = get("DB_ENCRYPTION_KEY").unwrap_or_default();
                let hmac = get("AUDIT_HMAC_KEY").unwrap_or_default();
                if !enc.is_empty() || !hmac.is_empty() {
                    app_pool = app_pool.with_audit_keys(enc.clone(), hmac.clone());
                }
                let admin_pool = match worker_dsn.as_deref().filter(|v| !v.is_empty()) {
                    Some(w_dsn) => {
                        let mut wp = setjoin_pg::WorkerPool::from_dsn(w_dsn, 4)
                            .map_err(|e| format!("SMTP submission DB_WORKER_DSN: {e}"))?;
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
        let mut server = Submission::new(db.clone())
            .with_tx_factory(tx_factory)
            .with_threat_gate(gate.clone() as Arc<dyn ThreatGate>)
            .with_auth_webhooks(Arc::new(crate::imap_runtime::AuthEvents(webhooks.clone())))
            .with_events(Arc::new(crate::smtp_events::SubmissionEvents(
                webhooks.clone(),
            )))
            .with_flags(flags.clone())
            .with_dummy_hash(setjoin_identity::login::dummy_hash(
                setjoin_config_secret::CryptoProfile::parse(
                    &get("CRYPTO_ALGORITHM_PROFILE").unwrap_or_default(),
                ),
            ))
            .with_blob_store(blobs.clone())
            .with_max_connections(submission_max)
            .with_per_user_max(per_user)
            .with_session_registry(registry.clone());
        if let Some(keys) = services.ews_approver_keys {
            server = server.with_ews_approver_keys(keys);
        }
        if let Some((cert, key)) = pair.clone() {
            server = server.with_starttls_files(cert, key)?;
        }
        if !server.threat_enforced() || !server.webhooks_wired() || !server.tx_factory_wired() {
            return Err(
                "submission activation refused: threat/webhook/tx_factory policy is not wired"
                    .into(),
            );
        }
        msa = Some((Arc::new(server), socket));
    }
    Ok(Some(SmtpRuntime {
        inbound: inbound_listeners,
        submission: msa,
        registry,
        revocations,
        direct,
        listen_hub: None,
        gate,
    }))
}

enum ConfigListener {
    Hub(setjoin_pg::ListenSubscription),
    Direct(setjoin_pg::workers::DirectListener),
}

impl ConfigListener {
    async fn connect(hub: Option<&setjoin_pg::ListenHub>, direct: &str) -> Option<Self> {
        if let Some(hub) = hub {
            match hub.subscribe("config_changed").await {
                Ok(sub) => return Some(Self::Hub(sub)),
                Err(err) => eprintln!("SMTP switch subscription unavailable: {err}"),
            }
        }
        if direct.is_empty() {
            return None;
        }
        match setjoin_pg::workers::DirectListener::connect(direct, "config_changed").await {
            Ok(listener) => Some(Self::Direct(listener)),
            Err(err) => {
                eprintln!("SMTP switch LISTEN failed: {err}");
                None
            }
        }
    }

    async fn recv(&mut self) -> bool {
        match self {
            Self::Hub(sub) => sub.recv().await.is_some(),
            Self::Direct(listener) => listener.recv().await.is_some(),
        }
    }
}

async fn watch_smtp_switch<F: std::future::Future<Output = ()>>(
    hub: Option<setjoin_pg::ListenHub>,
    direct: String,
    mut stop: watch::Receiver<bool>,
    mut refresh: impl FnMut() -> F,
) {
    let mut ticks = tokio::time::interval(Duration::from_secs(30));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut listener: Option<ConfigListener> = None;
    while !*stop.borrow() {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = ticks.tick() => {
                if listener.is_none() {
                    match tokio::time::timeout(Duration::from_secs(2), ConfigListener::connect(hub.as_ref(), &direct)).await {
                        Ok(connected) => listener = connected,
                        Err(_) => eprintln!("SMTP switch LISTEN timed out"),
                    }
                }
            }
            received = async { match &mut listener {
                Some(listener) => listener.recv().await,
                None => std::future::pending().await,
            } } => {
                if !received {
                    listener = None;
                }
            }
        }
        refresh().await;
    }
}

fn inbound_batch_warning(inbound_count: usize) -> Option<&'static str> {
    (inbound_count > 0).then_some(
        "SMTP warning: inbound FTRL batching INCREASES MEMORY FOOTPRINT when ML scoring is active. \
         Each inbound connection can retain up to 50 user models until the batch ends.",
    )
}

impl SmtpRuntime {
    /// Final DATA preflight for a separately authorized inbound TLS connector.
    /// Supply the listener's binding and retained guards before committing staged
    /// mail. On denial discard the message and close without exposing diagnostics.
    pub fn preflight_inbound_data<'a>(
        binding: Option<pipeline::Binding>,
        chain: &mut SmtpRuntimeGuardChain<'_>,
        data: Data<'a>,
    ) -> Result<Admission<'a>, Denial> {
        let live = data.live;
        let result = if binding == Some(live.binding) {
            chain.evaluate(data)
        } else {
            Err(Denial::Pipeline(pipeline::Error::InvalidBinding))
        };
        result.inspect_err(|_| {
            // A refusal after the terminator must also retire the pipeline.
            let _ = chain.pipeline.observe(pipeline::Live {
                aborted: true,
                ..live
            });
        })
    }

    /// Multiplex `session_revoke` onto a shared [`setjoin_pg::ListenHub`] (#543).
    pub fn with_listen_hub(mut self, hub: setjoin_pg::ListenHub) -> Self {
        self.listen_hub = Some(hub);
        self
    }

    /// Serve until `stop` flips; sessions end with the listener.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        // A cold registry cannot reject already-revoked password sessions: load a
        // bounded snapshot before the submission listener accepts (as IMAP does).
        if self.submission.is_some() {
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
                eprintln!(
                    "SMTP revocation snapshot unavailable; retrying before accepting sessions"
                );
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {},
                }
            }
        }
        if let Some(warning) = inbound_batch_warning(self.inbound.len()) {
            eprintln!("{warning}");
        }
        let mut tasks = tokio::task::JoinSet::new();
        {
            let gate = self.gate;
            let registry = self.registry;
            let has_submission = self.submission.is_some();
            let switch_stop = stop.clone();
            let hub = self.listen_hub.clone();
            let direct = self.direct.clone();
            tasks.spawn(async move {
                watch_smtp_switch(hub, direct, switch_stop, || async {
                    match tokio::time::timeout(Duration::from_secs(2), gate.reload_flags()).await {
                        Ok(Ok(()))
                            if has_submission && !gate.enabled("feature.smtp_submission") =>
                        {
                            registry.evict_all();
                        }
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => eprintln!("SMTP switch reload failed: {err}"),
                        Err(_) => eprintln!("SMTP switch reload timed out"),
                    }
                })
                .await;
            });
        }
        if self.submission.is_some() {
            let mut revoked_stop = stop.clone();
            let revocations = self.revocations.clone();
            let direct = self.direct.clone();
            let hub = self.listen_hub.clone();
            tasks.spawn(async move {
                let shutdown = async move {
                    while !*revoked_stop.borrow() {
                        if revoked_stop.changed().await.is_err() {
                            break;
                        }
                    }
                };
                if let Some(hub) = hub {
                    let _ = revocations.run_with_hub(hub, shutdown).await;
                } else {
                    let _ = revocations.run(direct, shutdown).await;
                }
            });
        }
        for (server, listener) in self.inbound {
            let stop = stop.clone();
            tasks.spawn(async move {
                let _ = server.serve(listener, stop).await;
            });
        }
        if let Some((server, listener)) = self.submission {
            let stop = stop.clone();
            tasks.spawn(async move {
                let _ = server.serve(listener, stop).await;
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

/// Log optional SMTP failures while systemd retains the sockets.
pub fn start_or_log(result: Result<Option<SmtpRuntime>, String>) -> Option<SmtpRuntime> {
    match result {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("SMTP not started: {error}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::Generation;
    use setjoin_smtp::{
        dmarc_alignment_eval as dmarc, envelope_sender_size_guard as envelope,
        rcpt_domain_relay_guard as relay, relay_hop_guard as hops, requiretls_policy_guard as tls,
        size_ext_param_guard as size,
        tls_cipher_floor::{KeyExchange, TlsSession, Validity},
    };
    use std::collections::HashMap;

    const BINDING: pipeline::Binding = pipeline::Binding {
        tenant_id: 7,
        conn_id: 3,
        generation: Generation(1),
    };
    const LIVE: pipeline::Live = pipeline::Live {
        binding: BINDING,
        aborted: false,
        revoked: false,
    };
    const TLS_BINDING: tls::Binding = tls::Binding {
        tenant_id: BINDING.tenant_id,
        conn_id: BINDING.conn_id,
        generation: BINDING.generation,
    };
    const PEER: &str = "192.0.2.8";
    const FROM: &[u8] = b"From: sender@example.org\r\n";

    #[test]
    fn inbound_proxy_keys_keep_smtp_and_legacy_namespaces_separate() {
        assert_eq!(
            recipient_proxy_key("Sales+Orders@Example.TEST").as_deref(),
            Some("smtp:sales+orders@example.test")
        );
        for address in [
            "IMCEAEX-_o=Old_cn=Ada+20West@example.test",
            "imceaex-_o=OLD_cn=ADA+20WEST@other.test",
        ] {
            assert_eq!(
                recipient_proxy_key(address).as_deref(),
                Some("/o=old/cn=ada west")
            );
        }
        for address in [
            "IMCEAEX-_cn=+41da@example.test",
            "imceaex-not-a-dn@example.test",
        ] {
            assert_eq!(recipient_proxy_key(address), None);
        }
    }

    fn aligned_data(record: &dmarc::Record) -> Data<'_> {
        Data {
            live: LIVE,
            pipeline_policy: pipeline::Policy {
                max_queued_commands: 1,
                max_line_bytes: 1024,
            },
            final_line: b".\r\n",
            buffered_bytes: 0,
            monotonic_seconds: 2,
            unix_seconds: 100,
            peer: PEER,
            transport: tls::Snapshot {
                binding: TLS_BINDING,
                state: tls::State::Active,
                tls: Some(TlsSession {
                    version: 0x0304,
                    cipher_suite: 0x1301,
                    key_exchange: KeyExchange::Ecdhe,
                    compression_method: 0,
                    certificate: Some(Validity {
                        not_before: 0,
                        not_after: 200,
                    }),
                }),
                certificate_verified: true,
                post_tls_requiretls: false,
            },
            tls_policy: tls::Policy {
                require_tls: true,
                max_hops: 8,
                max_recipients: 4,
            },
            requiretls_parameters: &[],
            headers: &[("From", "sender@example.org")],
            envelope_policy: envelope::Policy {
                max_message_bytes: 1024,
                require_size: false,
                eight_bit_mime: false,
                smtp_utf8: false,
            },
            mail_argument: "FROM:<sender@example.org>",
            transfer: envelope::Transfer {
                declared_size: None,
                message_bytes: FROM.len() + 2,
                has_utf8_headers: false,
                has_eight_bit_body: false,
            },
            recipients: &["recipient@example.test"],
            record,
            authentication: dmarc::Request {
                from_domains: &["example.org"],
                from_status: dmarc::DomainStatus::Exists,
                policy_domain: "example.org",
                spf_pass: Some("example.org"),
                dkim_passes: &[],
                sample_seed: 0,
            },
        }
    }

    fn staged_pipeline(data: &Data<'_>) -> pipeline::SmtpPipeliningSyncBanGuard {
        use pipeline::{Event, Verb};

        // Revocation can arrive between the last body line and the preflight.
        let mut pipeline = pipeline::SmtpPipeliningSyncBanGuard::new(
            BINDING,
            pipeline::Transport::Tls,
            pipeline::SessionPolicy {
                require_tls: true,
                allow_auth: false,
                max_burst: data.pipeline_policy.max_queued_commands,
                max_wire_line: data.pipeline_policy.max_line_bytes,
            },
        )
        .unwrap();
        let mut stage = |event: Event<'_>| {
            pipeline
                .apply(LIVE, data.pipeline_policy, event, 1)
                .unwrap();
        };
        fn command(wire: &[u8]) -> Event<'_> {
            Event::Command {
                wire,
                buffered_bytes: 0,
            }
        }
        stage(Event::BannerSent { buffered_bytes: 0 });
        stage(command(b"EHLO mx.example.org\r\n"));
        stage(Event::FinalReply(Verb::Ehlo));
        stage(command(
            format!("MAIL {}\r\n", data.mail_argument).as_bytes(),
        ));
        stage(Event::FinalReply(Verb::Mail));
        for address in data.recipients {
            stage(command(format!("RCPT TO:<{address}>\r\n").as_bytes()));
            stage(Event::FinalReply(Verb::Rcpt));
        }
        stage(command(b"DATA\r\n"));
        stage(Event::DataReady { buffered_bytes: 0 });
        for wire in [FROM, b"\r\n"] {
            stage(Event::DataLine {
                wire,
                buffered_bytes: 0,
            });
        }
        pipeline
    }

    fn preflight(
        binding: Option<pipeline::Binding>,
        edit: impl FnOnce(&mut Data<'_>),
    ) -> Result<size::Usage, Denial> {
        let record = dmarc::Record::parse("v=DMARC1; p=reject").unwrap();
        let mut data = aligned_data(&record);
        edit(&mut data);
        let mut pipeline = staged_pipeline(&data);
        let mut budget = size::SizeExtParamGuard::new(
            size::Binding {
                tenant_id: BINDING.tenant_id,
                session_id: BINDING.conn_id,
                generation: BINDING.generation,
            },
            size::Policy {
                max_message_bytes: 1024,
                max_session_bytes: 4096,
                max_recipient_bytes: 4096,
            },
            size::Source::Inbound,
        )
        .unwrap();
        let routes = relay::RcptDomainRelayGuard::new(relay::Policy {
            tenant_id: BINDING.tenant_id,
            generation: BINDING.generation,
            accepted_domains: &[relay::AcceptedDomain {
                tenant_id: BINDING.tenant_id,
                name: "example.test",
                verified: true,
            }],
            partner: None,
            allow_ip_literals: false,
            max_recipients: data.tls_policy.max_recipients,
            max_hops: data.tls_policy.max_hops,
        })
        .unwrap();
        let mut chain = SmtpRuntimeGuardChain {
            pipeline: &mut pipeline,
            transport: &mut tls::RequireTlsPolicyGuard::new(TLS_BINDING).unwrap(),
            budget: &mut budget,
            routes: &routes,
            trace: &hops::Policy {
                max_hops: data.tls_policy.max_hops,
                local_relay: "mx.example.test",
                trusted_relays: &[PEER],
            },
        };
        let result = SmtpRuntime::preflight_inbound_data(binding, &mut chain, data);
        if result.is_err() {
            assert!(
                pipeline.observe(LIVE).is_err(),
                "denied session still usable"
            );
        }
        result.map(|admission| admission.usage)
    }

    #[test]
    fn preflight_denies_missing_or_stale_listener_binding() {
        let stale = pipeline::Binding {
            generation: Generation(2),
            ..BINDING
        };
        for binding in [None, Some(stale)] {
            assert_eq!(
                preflight(binding, |_| {}),
                Err(Denial::Pipeline(pipeline::Error::InvalidBinding))
            );
        }
    }

    #[test]
    fn preflight_denies_revoked_session() {
        assert_eq!(
            preflight(Some(BINDING), |data| data.live.revoked = true),
            Err(Denial::Pipeline(pipeline::Error::Revoked))
        );
    }

    #[test]
    fn preflight_denies_malformed_envelope() {
        assert_eq!(
            preflight(Some(BINDING), |data| {
                data.mail_argument = "FROM:<a..b@example.org>";
            }),
            Err(Denial::Envelope(envelope::Error::InvalidSender))
        );
    }

    #[test]
    fn preflight_preserves_tls_and_relay_denials() {
        assert_eq!(
            preflight(Some(BINDING), |data| data.transport.tls = None),
            Err(Denial::Transport(tls::Rejection::Downgraded))
        );
        assert_eq!(
            preflight(Some(BINDING), |data| {
                data.recipients = &["recipient@example.test", "external@example.org"];
            }),
            Err(Denial::Recipient(relay::Rejection::RelayDenied))
        );
    }

    #[test]
    fn preflight_allows_and_charges_aligned_local_delivery_once() {
        let bytes = (FROM.len() + 2) as u64;
        assert_eq!(
            preflight(Some(BINDING), |_| {}),
            Ok(size::Usage {
                session_bytes: bytes,
                recipient_bytes: bytes
            })
        );
    }

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }
    fn hooks() -> Option<crate::webhook::Dispatcher> {
        Some(crate::webhook::Dispatcher::new(
            setjoin_pg::WorkerPool::from_dsn("postgres://nobody@127.0.0.1:9/none", 2).unwrap(),
            None,
        ))
    }
    async fn socket() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn switch_reloads_after_notification_receiver_closes() {
        let hub = setjoin_pg::ListenHub::spawn(
            "postgres://nobody@127.0.0.1:9/none",
            tokio_util::sync::CancellationToken::new(),
        )
        .unwrap();
        let (stop, shutdown) = watch::channel(false);
        let (observed, mut refreshes) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(watch_smtp_switch(
            Some(hub.clone()),
            String::new(),
            shutdown,
            move || {
                observed.send(()).unwrap();
                std::future::ready(())
            },
        ));
        refreshes.recv().await.unwrap();
        hub.shutdown().await;
        tokio::time::timeout(Duration::from_secs(1), refreshes.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::advance(Duration::from_secs(30)).await;
        refreshes.recv().await.unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn fractional_durations_preserve_whole_nanoseconds_across_digits() {
        for (text, nanos) in [
            ("0.00000000005m", 3),
            ("0.000000000005h", 18),
            ("1s0.00000000009m", 1_000_000_005),
            ("0.9999999999s", 999_999_999),
        ] {
            assert_eq!(parse_duration_text(text), Some(Duration::from_nanos(nanos)));
        }
    }

    #[test]
    fn sandbox_defaults_closed_unless_explicitly_open() {
        let defaults = setjoin_boot::HostConfig::parse_ordered("", &[]).unwrap();
        assert_eq!(defaults.string("sandbox.fail_mode"), "closed");

        for (mode, closed) in [
            (None, true),
            (Some(""), true),
            (Some("closed"), true),
            (Some("open"), false),
        ] {
            let mut settings = vec![
                ("SANDBOX_ENABLED", "true"),
                ("SANDBOX_CAPE_URL", "https://sandbox.example.test"),
            ];
            if let Some(value) = mode {
                settings.push(("SANDBOX_FAIL_MODE", value));
            }
            let config = inbound_config(&env(&settings), Arc::new(Default::default())).unwrap();
            assert_eq!(config.sandbox.unwrap().fail_closed, closed, "{mode:?}");
        }
    }

    #[test]
    fn inbound_links_use_only_the_derived_key_never_the_master_secret() {
        let cache = || Arc::new(setjoin_mail_security::smime::trust::TrustCache::default());
        let key = "ab".repeat(32);
        let derived = inbound_config(
            &env(&[
                ("SMTP_LINK_PROTECT_KEY", &key),
                ("SMTP_LINK_PROTECT_VERSION", "3"),
            ]),
            cache(),
        )
        .unwrap();
        let links = derived.links.unwrap();
        assert_eq!((links.key, links.version), (vec![0xab; 32], 3));
        // JWT_SECRET alone no longer enables link signing: SMTP never reads it.
        let master =
            inbound_config(&env(&[("JWT_SECRET", "x".repeat(40).as_str())]), cache()).unwrap();
        assert!(master.links.is_none());
        assert!(inbound_config(&env(&[("SMTP_LINK_PROTECT_KEY", "short")]), cache()).is_err());
    }

    #[test]
    fn inbound_batch_warning_is_absent_without_inbound_listeners() {
        // A submission socket is separate from the inbound listener collection.
        assert_eq!(inbound_batch_warning(0), None);
    }

    #[test]
    fn inbound_batch_warning_is_single_for_one_or_two_listeners() {
        for count in [1, 2] {
            assert_eq!(
                inbound_batch_warning(count),
                Some("SMTP warning: inbound FTRL batching INCREASES MEMORY FOOTPRINT when ML scoring is active. Each inbound connection can retain up to 50 user models until the batch ends.")
            );
        }
    }

    #[test]
    fn required_names_follow_the_activated_sockets() {
        assert_eq!(active_protocols(true, false, false), vec!["smtp"]);
        assert_eq!(active_protocols(false, true, false), vec!["smtp"]);
        assert_eq!(active_protocols(false, false, true), vec!["submission"]);
        assert_eq!(
            active_protocols(true, true, true),
            vec!["smtp", "submission"]
        );
        assert!(active_protocols(false, false, false).is_empty());
    }

    #[tokio::test]
    async fn no_socket_means_go_still_owns_smtp() {
        let result = start(None, None, None, &env(&[]), None, None);
        assert!(matches!(result, Ok(None)));
    }

    #[tokio::test]
    async fn dispatcher_and_gate_are_mandatory() {
        let base = env(&[("DB_DSN", "postgres://x@127.0.0.1:9/d")]);
        let e = start(Some(socket().await), None, None, &base, None, None)
            .err()
            .expect("refused");
        assert!(e.contains("webhook dispatcher"), "{e}");
        let e = start(Some(socket().await), None, None, &base, None, hooks())
            .err()
            .expect("refused");
        assert!(e.contains("gate"), "{e}");
    }

    #[tokio::test]
    async fn a_configuration_error_is_logged_and_smtp_stays_down() {
        // Missing threat gate: start() refuses, start_or_log() keeps the process
        // (and its HTTPS front door) alive with no SMTP runtime.
        let refused = start(Some(socket().await), None, None, &env(&[]), None, hooks());
        assert!(refused.is_err());
        assert!(start_or_log(refused).is_none());
        assert!(start_or_log(Ok(None)).is_none());
    }

    #[test]
    fn certificate_pair_needs_both_halves_and_falls_back_to_tls_cert() {
        assert!(certificate_pair(&env(&[])).unwrap().is_none());
        assert!(certificate_pair(&env(&[("SMTP_TLS_CERT_FILE", "/c")])).is_err());
        let (c, k) = certificate_pair(&env(&[("TLS_CERT", "/c"), ("TLS_KEY", "/k")]))
            .unwrap()
            .unwrap();
        assert_eq!((c.to_str(), k.to_str()), (Some("/c"), Some("/k")));
        let (c, _) = certificate_pair(&env(&[
            ("SMTP_TLS_CERT_FILE", "/s"),
            ("SMTP_TLS_KEY_FILE", "/k"),
            ("TLS_CERT", "/c"),
            ("TLS_KEY", "/k"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(c.to_str(), Some("/s"));
    }
}
