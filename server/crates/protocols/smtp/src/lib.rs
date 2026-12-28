//! Inbound SMTP session. Whole-listener activation belongs to #351.
#![forbid(unsafe_code)]
pub mod accepted_domains;
pub mod accepted_domains_coexistence_guard;
pub mod accepted_domains_router;
pub mod addr_literal_policy_guard;
mod admission;
pub mod arc_sealing_policy;
pub mod auth_brute_lockout_guard;
pub mod auth_mechanism_policy_guard;
pub mod auth_plain_tls_gate_guard;
pub mod auth_rate_bucket_guard;
pub mod auth_rate_guard;
pub mod bdat_chunk_limit_guard;
pub mod bdat_chunking_guard;
pub mod bounce_dsn_rate_guard;
pub mod bounce_suppression_ledger;
pub mod chunking_bdat_size_guard;
pub mod chunking_pipeline_guard;
pub mod command_verb_rate_guard;
mod delivery;
pub mod dmarc_alignment_eval;
pub mod dsn_delivery_status;
pub mod dsn_generator;
pub mod dsn_policy_gate;
pub mod dsn_rate_guard;
pub mod dsn_receipt_policy_guard;
pub mod dsn_relay_cap_guard;
pub mod ehlo_helo_syntax_guard;
pub mod ehlo_verb_allowlist_guard;
mod envelope;
pub mod envelope_sender_size_guard;
pub mod envelope_sender_spf_guard;
pub mod etrn_domain_auth_guard;
pub mod etrn_queue_acl_guard;
pub mod exchange_transport_policy;
mod framing;
pub mod greeting_rate_shield_guard;
pub mod inbound;
pub mod mail_auth;
pub mod mailflow_diagnostic;
pub mod mailflow_probe;
mod message;
pub mod mta_sts_policy_guard;
mod oauth;
pub mod outbound;
pub mod pipelining_sync_guard;
pub mod proxy_address_lookup;
pub mod proxy_rcpt;
pub mod queue_fairness_plan;
pub mod rcpt_domain_relay_guard;
pub mod rcpt_limit_window_guard;
pub mod receive_connector;
pub mod received_header_privacy;
pub mod recipient_rcpt_rate_guard;
mod reducer_reply;
pub mod relay_coexistence_guard;
pub mod relay_hop_guard;
pub mod requiretls_policy;
pub mod requiretls_policy_guard;
pub mod runtime_guard_chain;
pub mod size_ext_param_guard;
pub mod smime;
pub mod smime_policy;
pub mod smime_policy_guard;
pub mod smtp_auth_mech_floor_guard;
pub mod smtp_chunking_bdat_cap_guard;
pub mod smtp_dane_tlsa_floor_guard;
pub mod smtp_dsn_envid_guard;
pub mod smtp_dsn_ret_envid_guard;
pub mod smtp_ehlo_fqdn_strict_guard;
pub mod smtp_etrn_reject_audit_guard;
pub mod smtp_etrn_turn_ban_guard;
pub mod smtp_max_rcpt_tarpit_guard;
pub mod smtp_mta_sts_enforce_guard;
pub mod smtp_pipelining_order_guard;
pub mod smtp_pipelining_sync_ban_guard;
pub mod smtp_rcpt_domain_relay_guard;
pub mod smtp_rcpt_tarpit_cap_guard;
pub mod smtp_starttls_strip_ban_guard;
pub mod smtp_vrfy_expn_block_guard;
pub mod smtp_vrfy_expn_disable_guard;
pub mod srs_envelope_rewrite;
pub mod starttls_strip_detect_guard;
pub mod submission;
mod tls;
pub mod tls_cipher_floor;
pub mod tls_dane_policy_guard;
pub mod tls_downgrade_ledger;
pub mod tls_rpt_parse_guard;
pub mod tlsrpt_dispatch_budget;
pub mod tnef_summary;
pub mod verp_bounce_classifier;
pub mod vrfy_expn_disable_guard;
pub use delivery::{DeliveryEvents, DeliveryFeatures, RawBlobs};
use envelope::Envelope;
use std::{io, sync::Arc, time::Duration};
pub use submission::Submission;
pub use tls::{server_config as production_tls, server_config_with_pqc as production_tls_with_pqc};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

/// Direct deliveries return message and optional publication subjects. A
/// group expansion or durable hold has no single message and no publication.
struct DataResult {
    message: Option<i64>,
    subject_user: Option<i64>,
    subject_mailbox: Option<i64>,
    enrolled: bool,
}

impl DataResult {
    fn decode(row: &setjoin_pg::Row) -> Option<Self> {
        let result = Self {
            message: row.try_get(0).ok()?,
            subject_user: row.try_get(1).ok()?,
            subject_mailbox: row.try_get(2).ok()?,
            enrolled: row.try_get(3).ok()?,
        };
        if (result.message.is_none() && result.subject_mailbox.is_some())
            || (result.subject_mailbox.is_none() && result.subject_user.is_some())
            || (result.subject_user.is_none() && result.enrolled)
        {
            return None;
        }
        Some(result)
    }
}

/// One accepted DATA, even for fanout or a moderation hold. SMTP has no
/// client retry key. Only log the server-generated ID for an uncertain commit.
async fn accept_data(
    mut tx: setjoin_pg::WorkerTx,
    effect: setjoin_pg::MailEffect,
) -> Result<(), ()> {
    use ring::rand::SecureRandom;
    use setjoin_contracts::ids::OperationId;
    use setjoin_pg::CommandOutcome;

    let mut id = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut id).is_err() {
        let _ = tx.rollback().await;
        return Err(());
    }
    let operation = OperationId(id);
    if tx.record_effect(operation, effect).await.is_err() {
        let _ = tx.rollback().await;
        return Err(());
    }
    match tx.commit_outcome(operation, ()).await {
        CommandOutcome::Committed(()) => Ok(()),
        CommandOutcome::RolledBack(_) => Err(()),
        CommandOutcome::Unknown { operation } => {
            eprintln!(
                "setjoin-smtp: {effect:?} commit unknown, operation={}",
                setjoin_pg::operation_hex(operation)
            );
            Err(())
        }
    }
}

pub(crate) fn format_pg_error(err: setjoin_pg::StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code @ ("57P01" | "57P02" | "57P03")) => {
            format!("FATAL: {} (SQLSTATE {code})", err.message)
        }
        Some(code) => format!("ERROR: {} (SQLSTATE {code})", err.message),
        None => err.message,
    }
}

pub(crate) async fn worker_query(
    pool: &setjoin_pg::WorkerPool,
    sql: &str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, String> {
    pool.query_statement(sql, params)
        .await
        .map_err(format_pg_error)
}

/// Worker-pool-backed `SpamModelDb` adapter keeping `setjoin-spam` free of `worker-pool`.
pub struct SpamModelPool(pub setjoin_pg::WorkerPool);

impl setjoin_spam::SpamModelDb for SpamModelPool {
    fn load_model<'a>(
        &'a self,
        user: i64,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<(Vec<u8>, bool)>, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            let rows = worker_query(
                &self.0,
                "SELECT model_bytes,disabled FROM user_spam_model WHERE user_id=$1",
                &[(&user, setjoin_pg::Type::INT8)],
            )
            .await?;
            Ok(rows
                .first()
                .map(|row| (row.get::<_, Vec<u8>>(0), row.get::<_, bool>(1))))
        })
    }
}

struct Effective {
    auth: Option<mail_auth::MailAuth>,
    greylisting: bool,
    features: DeliveryFeatures,
}
pub struct Server {
    proxy_routes: Option<Arc<proxy_rcpt::InboundRoutes>>,
    auth: Option<mail_auth::MailAuth>,
    greylisting: bool,
    max_connections: usize,
    tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    starttls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    enforce: bool,
    db: Option<setjoin_pg::WorkerPool>,
    large: Arc<tokio::sync::Semaphore>,
    features: DeliveryFeatures,
    events: Option<Arc<dyn DeliveryEvents>>,
    blobs: Option<Arc<dyn RawBlobs>>,
    flags: Option<Arc<dyn submission::Flags>>,
    spam_store: Option<Arc<setjoin_spam::Store>>,
    inbound: Arc<inbound::Pipeline>,
}
impl Default for Server {
    fn default() -> Self {
        Self {
            proxy_routes: None,
            auth: None,
            db: None,
            greylisting: false,
            max_connections: 100,
            tls: None,
            starttls: None,
            enforce: false,
            large: Arc::new(tokio::sync::Semaphore::new(4)),
            features: DeliveryFeatures::default(),
            events: None,
            blobs: None,
            flags: None,
            spam_store: None,
            inbound: inbound::Pipeline::new(Default::default()),
        }
    }
}
impl Server {
    /// Opt into Exchange routing on a single-tenant inbound listener. The host
    /// maps tenant and recipient IDs to domain and user IDs respectively.
    /// Return None on revocation or when live configuration is unavailable.
    /// Relay and legacy database fallback are both disabled in this mode.
    pub fn with_proxy_routing(
        mut self,
        router: proxy_rcpt::ProxyRcptRouter<'static>,
        current: impl Fn() -> Option<proxy_rcpt::Binding> + Send + Sync + 'static,
    ) -> Self {
        self.proxy_routes = Some(Arc::new(proxy_rcpt::InboundRoutes {
            router,
            current: Box::new(current),
        }));
        self
    }

    pub fn with_inbound_config(mut self, config: inbound::Config) -> Self {
        self.inbound = inbound::Pipeline::new(config);
        self
    }
    pub fn with_spam_store(mut self, store: Arc<setjoin_spam::Store>) -> Self {
        self.spam_store = Some(store);
        self
    }
    pub fn spam_stats(&self) -> setjoin_spam::BatchStats {
        self.spam_store
            .as_ref()
            .map_or(Default::default(), |s| s.stats())
    }
    pub fn with_mail_auth(mut self, auth: mail_auth::MailAuth) -> Self {
        self.auth = Some(auth);
        self
    }
    pub fn with_greylisting(mut self, enabled: bool) -> Self {
        self.greylisting = enabled;
        self
    }
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }
    pub fn with_tls(mut self, tls: Arc<tokio_rustls::rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self
    }
    /// Production TLS (#501, #559) uses the shared cipher/curve policy and
    /// `setjoin_tls::ReloadingPem`, so a renewed certificate is served on new
    /// handshakes without a restart while retaining the last-known-good pair
    /// on transient/corrupt writes.
    pub fn with_tls_files(
        mut self,
        cert: std::path::PathBuf,
        key: std::path::PathBuf,
    ) -> Result<Self, String> {
        self.tls = Some(tls::server_config(&cert, &key)?);
        Ok(self)
    }
    /// Opportunistic STARTTLS on a plaintext inbound listener (:25, #309 item 3).
    pub fn with_starttls(mut self, tls: Arc<tokio_rustls::rustls::ServerConfig>) -> Self {
        self.starttls = Some(tls);
        self
    }
    /// Opportunistic STARTTLS backed by `setjoin_tls::ReloadingPem` (#309 item 3).
    pub fn with_starttls_files(
        mut self,
        cert: std::path::PathBuf,
        key: std::path::PathBuf,
    ) -> Result<Self, String> {
        self.starttls = Some(tls::server_config(&cert, &key)?);
        Ok(self)
    }
    /// Per-session feature flags (`feature_toggles`): greylisting, mail
    /// authentication and delivery settings follow the live registry.
    pub fn with_flags(mut self, flags: Arc<dyn submission::Flags>) -> Self {
        self.flags = Some(flags);
        self
    }
    fn tls_config(&self) -> io::Result<Option<Arc<tokio_rustls::rustls::ServerConfig>>> {
        Ok(self.tls.clone())
    }
    fn starttls_config(&self) -> io::Result<Option<Arc<tokio_rustls::rustls::ServerConfig>>> {
        Ok(self.starttls.clone())
    }
    fn has_starttls(&self) -> bool {
        self.starttls.is_some()
    }
    fn effective(&self) -> Effective {
        let Some(flags) = &self.flags else {
            return Effective {
                auth: self.auth.clone(),
                greylisting: self.greylisting,
                features: self.features.clone(),
            };
        };
        let on = |key: &str| flags.enabled(key);
        Effective {
            auth: self.auth.clone().map(|auth| {
                auth.with_features(mail_auth::Features {
                    spf: on("feature.spf"),
                    dkim: on("feature.dkim"),
                    dmarc: on("feature.dmarc"),
                    arc: on("feature.arc"),
                })
            }),
            greylisting: on("feature.greylisting"),
            features: DeliveryFeatures {
                rules: true,
                vacation: true,
                journaling: on("feature.journaling"),
                retention: on("feature.retention"),
                full_text_search: true,
                audit: true,
                external_first_time: on("feature.external_sender_first_time"),
            },
        }
    }
    pub fn with_tls_enforce(mut self, enforce: bool) -> Self {
        self.enforce = enforce;
        self
    }
    pub fn with_delivery_features(mut self, features: DeliveryFeatures) -> Self {
        self.features = features;
        self
    }
    pub fn with_delivery_events(mut self, events: Arc<dyn DeliveryEvents>) -> Self {
        self.events = Some(events);
        self
    }
    pub fn with_blob_store(mut self, blobs: Arc<dyn RawBlobs>) -> Self {
        self.blobs = Some(blobs);
        self
    }

    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_database(mut self, db: setjoin_pg::WorkerPool) -> Self {
        self.spam_store = Some(Arc::new(setjoin_spam::Store::new(Arc::new(SpamModelPool(
            db.clone(),
        )))));
        self.db = Some(db);
        self
    }
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        self.inbound.initialize(self.flags.as_deref()).await;
        let mut sessions = tokio::task::JoinSet::new();
        let slots = Arc::new(tokio::sync::Semaphore::new(self.max_connections));
        // Bound refused sessions separately. A stalled TLS handshake must
        // never block subsequent admissions (#488).
        let refusals = Arc::new(tokio::sync::Semaphore::new(REFUSALS));
        let mut owned = std::collections::HashMap::new();
        loop {
            tokio::select! {
             _=stop.changed()=>break,
             conn=listener.accept()=>{
                let (socket,peer)=conn?;
                if self.flags.as_ref().is_some_and(|f| !f.protocol_enabled("feature.smtp_inbound")) {
                    drop(socket);
                    continue;
                }
                let ip=peer.ip().to_canonical().to_string();
                if !admission::allow(&self,&ip).await {
                    refuse(&mut sessions,&refusals,socket,self.tls_config().ok().flatten(),b"421 Too many connections from your IP\r\n").await;
                    continue;
                }
                let Ok(slot)=slots.clone().try_acquire_owned() else {
                    refuse(&mut sessions,&refusals,socket,self.tls_config().ok().flatten(),b"421 Too many connections, try again later\r\n").await;
                    continue;
                };
                let id=admission::session_id(&ip);
                admission::open(&self,&id,&ip,self.tls.is_some()).await;
                let server=self.clone();let sid=id.clone();
                let task=sessions.spawn(async move {
                    let _slot=slot;
                    let result=session(server.clone(),socket,&sid).await;
                    if !matches!(result,Ok(true)){admission::close(&server,&sid).await;}
                    result.map(|_|())
                });
                owned.insert(task.id(),id);
             },
             Some(done)=sessions.join_next_with_id()=>{let id=match done{Ok((id,_))=>id,Err(error)=>error.id()};owned.remove(&id);}
            }
        }
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        for id in owned.values() {
            admission::close(&self, id).await;
        }
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Greeting,
    Ehlo,
    Mail,
    Rcpt,
    Data,
}

// DATA and BDAT LAST consume the transaction even when line validation fails.
fn finish_message(
    phase: &mut Phase,
    envelope: &mut Envelope,
    body: &framing::Body,
) -> Result<Envelope, String> {
    *phase = Phase::Ehlo;
    let mail = std::mem::take(envelope);
    match body.line_error(mail.binary()) {
        Some(error) => Err(error),
        None => Ok(mail),
    }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;
async fn session(server: Arc<Server>, socket: TcpStream, session_id: &str) -> io::Result<bool> {
    let ip = socket.peer_addr()?.ip().to_canonical().to_string();
    let eff = server.effective();
    let spam_batch = server
        .spam_store
        .as_ref()
        .map(|store| Arc::new(tokio::sync::Mutex::new(store.batch())));
    // #271 item 3: an implicit-TLS listener starts already encrypted, so
    // TLS enforcement is satisfied and nested STARTTLS is rejected.
    let (stream, mut upgraded): (BoxStream, bool) = if let Some(tls) = server.tls_config()? {
        let tls = tokio::time::timeout(
            Duration::from_secs(300),
            tokio_rustls::TlsAcceptor::from(tls.clone()).accept(socket),
        )
        .await
        .map_err(io::Error::other)??;
        (Box::new(tls), true)
    } else {
        (Box::new(socket), false)
    };
    let mut io = BufReader::new(stream);
    io.get_mut().write_all(b"220 mailserver ESMTP\r\n").await?;
    let mut phase = Phase::Greeting;
    let mut envelope = Envelope::default();
    let mut partial = None;
    let mut spf = "none";
    let mut helo = String::new();
    let mut bytes_received: i64 = 0;

    loop {
        let line =
            match tokio::time::timeout(Duration::from_secs(300), framing::command(&mut io)).await {
                Err(_) => {
                    io.get_mut()
                        .write_all(b"421 4.4.2 Connection timed out\r\n")
                        .await?;
                    return Ok(false);
                }
                Ok(line) => match line? {
                    framing::Line::Eof => return Ok(false),
                    framing::Line::InvalidBdat => {
                        io.get_mut().write_all(b"501 Syntax error\r\n").await?;
                        return Ok(false);
                    }
                    framing::Line::TooLong => {
                        io.get_mut()
                            .write_all(b"500 5.5.2 Line too long\r\n")
                            .await?;
                        continue;
                    }
                    framing::Line::Invalid => {
                        io.get_mut()
                            .write_all(b"500 5.5.2 Invalid command line\r\n")
                            .await?;
                        continue;
                    }
                    framing::Line::Command(line) => line,
                },
            };
        let (token, arg) = line.split_once(' ').unwrap_or((&line, ""));
        // Dispatch parsed requests only at an SMTP space boundary. Reply to
        // bad arguments in the active transaction state.
        let wire = format!("{line}\r\n");
        let parsed = smtp_proto::Request::parse(&mut wire.as_bytes().iter());
        let upper = token.to_ascii_uppercase();
        let command = parsed
            .as_ref()
            .ok()
            .filter(|r| token.eq_ignore_ascii_case(r.name()))
            .map(|r| r.name())
            .unwrap_or(&upper);
        let reply = match command {
            "EHLO" | "HELO" => {
                phase = Phase::Ehlo;
                envelope = Envelope::default();
                partial = None;
                helo = arg.to_string();
                admission::update(
                    &server,
                    session_id,
                    "ehlo",
                    Some(&helo),
                    None,
                    &envelope.to,
                    upgraded,
                    None,
                    bytes_received,
                )
                .await;
                if command == "EHLO" {
                    let capabilities = framing::ehlo(
                        !upgraded && server.has_starttls(),
                        framing::AuthCapabilities::None,
                    );
                    io.get_mut().write_all(capabilities.as_bytes()).await?;
                    continue;
                }
                "250 mailserver\r\n"
            }
            "MAIL" => {
                if server.enforce && !upgraded {
                    "530 5.7.0 Must issue STARTTLS first\r\n"
                } else if phase != Phase::Ehlo {
                    "503 Send EHLO/HELO first\r\n"
                } else {
                    envelope = match Envelope::mail(arg) {
                        Ok(mail) => mail,
                        Err(error) => {
                            io.get_mut().write_all(error.reply().as_bytes()).await?;
                            continue;
                        }
                    };
                    spf = if let Some(auth) = &eff.auth {
                        auth.mail_from(&envelope.from, &helo, &ip).await
                    } else {
                        "none"
                    };
                    phase = Phase::Mail;
                    admission::update(
                        &server,
                        session_id,
                        "mail_from",
                        Some(&helo),
                        Some(&envelope.from),
                        &envelope.to,
                        upgraded,
                        Some(spf),
                        bytes_received,
                    )
                    .await;
                    "250 OK\r\n"
                }
            }
            "RCPT" => {
                if !arg.to_ascii_uppercase().starts_with("TO:") {
                    "501 Syntax error\r\n"
                } else if phase != Phase::Mail && phase != Phase::Rcpt {
                    "503 Bad sequence of commands\r\n"
                } else {
                    // #271 item 1: RFC 5321 §4.5.5 allows an empty reverse path
                    // (`MAIL FROM:<>`) for bounces/DSNs; `phase` already enforces
                    // that MAIL preceded RCPT.
                    phase = Phase::Rcpt;
                    if envelope.to.len() >= 1000 {
                        "452 Too many recipients\r\n"
                    } else if let Ok(mut recipient) = envelope.rcpt(arg) {
                        let known = recipient_exists(&server, &mut recipient.address).await;
                        if known == Lookup::Failed {
                            // A lookup outage must be retried, never bounced (#488).
                            "451 4.3.0 Temporary lookup failure, please try again later\r\n"
                        } else if known != Lookup::Found {
                            "550 No such user here\r\n"
                        } else if greylisted(
                            eff.greylisting,
                            server.db.as_ref(),
                            &ip,
                            &envelope.from,
                            &recipient.address,
                        )
                        .await
                        {
                            "450 Greylisted — please retry in a few minutes\r\n"
                        } else {
                            envelope.accept(recipient);
                            admission::update(
                                &server,
                                session_id,
                                "rcpt_to",
                                Some(&helo),
                                Some(&envelope.from),
                                &envelope.to,
                                upgraded,
                                Some(spf),
                                bytes_received,
                            )
                            .await;
                            "250 OK\r\n"
                        }
                    } else {
                        "501 Syntax error\r\n"
                    }
                }
            }
            "DATA" | "BDAT" => {
                let transfer = framing::Transfer::parse(command, arg, &envelope, partial.as_ref())
                    .and_then(|transfer| {
                        if phase != Phase::Rcpt && partial.is_none() {
                            Err("503 Need MAIL and RCPT before DATA\r\n")
                        } else if envelope.to.is_empty() {
                            Err("554 5.5.1 No valid recipients\r\n")
                        } else {
                            Ok(transfer)
                        }
                    });
                let transfer = match transfer {
                    Ok(transfer) => transfer,
                    Err(reply) => {
                        io.get_mut().write_all(reply.as_bytes()).await?;
                        if command == "BDAT" {
                            // The peer may already have sent an unbounded payload.
                            return Ok(false);
                        }
                        continue;
                    }
                };
                if partial.is_none() {
                    phase = Phase::Data;
                    admission::update(
                        &server,
                        session_id,
                        "data",
                        Some(&helo),
                        Some(&envelope.from),
                        &envelope.to,
                        upgraded,
                        Some(spf),
                        bytes_received,
                    )
                    .await;
                }
                let body = match transfer
                    .receive(&mut io, server.large.clone(), &mut partial)
                    .await?
                {
                    framing::Received::Close => return Ok(false),
                    framing::Received::More => continue,
                    framing::Received::Complete(body) => body,
                };
                bytes_received = bytes_received.saturating_add(body.bytes.len() as i64);
                let completed = finish_message(&mut phase, &mut envelope, &body);
                let reply = match completed {
                    Err(ref error) => error.as_str(),
                    Ok(mail) => {
                        let service = delivery::Delivery {
                            proxy_routes: server.proxy_routes.clone(),
                            auth: eff.auth.clone(),
                            flags: server.flags.clone(),
                            inbound: server.inbound.clone(),
                            spam_batch: spam_batch.clone(),
                            recipients: mail.to,
                            spf,
                            db: server.db.clone(),
                            features: eff.features.clone(),
                            events: server.events.clone(),
                            blobs: server.blobs.clone(),
                        };
                        let result = service
                            .deliver_all(&mail.from, &helo, &ip, &body.bytes)
                            .await;
                        result
                            .as_ref()
                            .map(|_| "250 OK\r\n")
                            .unwrap_or_else(|error| delivery::failure(error))
                    }
                };
                admission::update(
                    &server,
                    session_id,
                    "ehlo",
                    Some(&helo),
                    None,
                    &envelope.to,
                    upgraded,
                    None,
                    bytes_received,
                )
                .await;
                io.get_mut().write_all(reply.as_bytes()).await?;
                continue;
            }
            "RSET" => {
                envelope = Envelope::default();
                partial = None;
                if phase != Phase::Greeting {
                    phase = Phase::Ehlo;
                    admission::update(
                        &server,
                        session_id,
                        "ehlo",
                        Some(&helo),
                        None,
                        &envelope.to,
                        upgraded,
                        None,
                        bytes_received,
                    )
                    .await;
                }
                "250 OK\r\n"
            }
            "NOOP" => "250 OK\r\n",
            "STARTTLS" => {
                if upgraded {
                    "503 TLS already active\r\n"
                } else if let Some(tls) = server.starttls_config()? {
                    io.get_mut()
                        .write_all(b"220 Ready to start TLS\r\n")
                        .await?;
                    // Discard any pipelined bytes buffered prior to TLS upgrade.
                    let stream = io.into_inner();
                    let tls = tokio::time::timeout(
                        Duration::from_secs(300),
                        tokio_rustls::TlsAcceptor::from(tls).accept(stream),
                    )
                    .await
                    .map_err(io::Error::other)??;
                    io = BufReader::new(Box::new(tls) as BoxStream);
                    upgraded = true;
                    // #271 item 4: RFC 3207 §4.2 requires discarding all prior
                    // SMTP session state (including EHLO/HELO) after STARTTLS.
                    phase = Phase::Greeting;
                    helo.clear();
                    envelope = Envelope::default();
                    partial = None;
                    spf = "none";
                    admission::update(
                        &server,
                        session_id,
                        "greeting",
                        None,
                        None,
                        &envelope.to,
                        upgraded,
                        None,
                        bytes_received,
                    )
                    .await;
                    continue;
                } else {
                    "503 STARTTLS not available\r\n"
                }
            }
            "QUIT" => {
                admission::update(
                    &server,
                    session_id,
                    "quit",
                    (!helo.is_empty()).then_some(helo.as_str()),
                    None,
                    &envelope.to,
                    upgraded,
                    None,
                    bytes_received,
                )
                .await;
                "221 Bye\r\n"
            }
            _ => "500 Command not recognized\r\n",
        };
        io.get_mut().write_all(reply.as_bytes()).await?;
        if command == "QUIT" || command == "STARTTLS" {
            admission::close(&server, session_id).await;
            io.get_mut().shutdown().await?;
            return Ok(true);
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    Found,
    Missing,
    /// The database could not answer: neither a yes nor a no.
    Failed,
}
async fn recipient_exists(server: &Server, recipient: &mut String) -> Lookup {
    if let Some(routes) = &server.proxy_routes {
        let (owner, primary) = match routes.local(recipient) {
            Ok(hit) => hit,
            Err(error) => return error,
        };
        let Some(db) = &server.db else {
            return Lookup::Failed;
        };
        if let Err(error) = routes.mailbox(db, owner, primary).await {
            return error;
        }
        // Rewrite only the address. Keep DSN parameters tied to this RCPT.
        *recipient = primary.to_owned();
        return Lookup::Found;
    }
    let addr = recipient.as_str();
    let Some(db) = &server.db else {
        return Lookup::Missing;
    };
    let Ok(rows) = worker_query(
        db,
        "SELECT EXISTS( \
        SELECT 1 FROM aliases a JOIN mailboxes m ON m.id=a.mailbox_id \
        WHERE a.email=lower($1) AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' \
        UNION SELECT 1 FROM mailboxes m WHERE m.email=lower($1) \
        AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' \
        UNION SELECT 1 FROM domains d JOIN mailboxes m ON m.id=d.catch_all_mailbox_id \
        WHERE lower($1) LIKE '%@' || d.name AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting')",
        &[(&addr, setjoin_pg::Type::TEXT)],
    )
    .await
    else {
        return Lookup::Failed;
    };
    if rows.first().is_some_and(|row| row.get::<_, bool>(0)) {
        Lookup::Found
    } else {
        Lookup::Missing
    }
}

const REFUSALS: usize = 64;
const REFUSAL_DEADLINE: Duration = Duration::from_secs(5);
/// Send a refusal without ever delaying the accept loop: bounded concurrency, a
/// short deadline for the whole exchange (including an implicit-TLS handshake),
/// and the socket is simply closed when the bound is exhausted.
async fn refuse(
    sessions: &mut tokio::task::JoinSet<io::Result<()>>,
    refusals: &Arc<tokio::sync::Semaphore>,
    socket: TcpStream,
    tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    reply: &'static [u8],
) {
    let Ok(permit) = refusals.clone().try_acquire_owned() else {
        return;
    };
    sessions.spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(REFUSAL_DEADLINE, reject(socket, tls, reply)).await;
        Ok(())
    });
}
async fn reject(
    mut socket: TcpStream,
    tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    reply: &[u8],
) -> io::Result<()> {
    if let Some(tls) = tls {
        let mut socket = tokio_rustls::TlsAcceptor::from(tls).accept(socket).await?;
        socket.write_all(reply).await?;
        socket.shutdown().await
    } else {
        socket.write_all(reply).await?;
        socket.shutdown().await
    }
}

async fn greylisted(
    enabled: bool,
    db: Option<&setjoin_pg::WorkerPool>,
    ip: &str,
    from: &str,
    to: &str,
) -> bool {
    if !enabled {
        return false;
    }
    let Some(db) = db else {
        return false;
    };
    let result = worker_query(
        db,
        "SELECT NOT greylist_check($1::inet,$2,$3)",
        &[
            (&ip, setjoin_pg::Type::TEXT),
            (&from, setjoin_pg::Type::TEXT),
            (&to, setjoin_pg::Type::TEXT),
        ],
    )
    .await;
    match result {
        Ok(rows) => rows.first().is_some_and(|row| row.get::<_, bool>(0)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod proptest_test;

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_pg::WorkerSkipGuc;

    #[tokio::test]
    async fn line_rejection_ends_data_and_bdat_last_transactions() {
        for (command, arg) in [("DATA", ""), ("BDAT", "1001 LAST")] {
            let mut mail = Envelope::mail("FROM:<sender@example.test> SIZE=1001 SMTPUTF8").unwrap();
            mail.accept(mail.rcpt("TO:<user@example.test>").unwrap());
            let mut phase = Phase::Data;
            let mut input = format!("{}\r\n", "x".repeat(999));
            if command == "DATA" {
                input.push_str(".\r\n");
            }
            input.push_str("MAIL FROM:<>\r\n");
            let (mut peer, stream) = tokio::io::duplex(2048);
            peer.write_all(input.as_bytes()).await.unwrap();
            let mut reader = BufReader::new(stream);
            let transfer = framing::Transfer::parse(command, arg, &mail, None).unwrap();
            let framing::Received::Complete(body) = transfer
                .receive(
                    &mut reader,
                    Arc::new(tokio::sync::Semaphore::new(1)),
                    &mut None,
                )
                .await
                .unwrap()
            else {
                panic!("expected a complete message")
            };
            let result = finish_message(&mut phase, &mut mail, &body);
            assert!(matches!(result, Err(error) if error.starts_with("550 Line too long")));
            assert!(phase == Phase::Ehlo);
            assert!(
                mail.from.is_empty()
                    && mail.to.is_empty()
                    && !mail.smtp_utf8
                    && mail.size.is_none()
            );
            assert!(matches!(framing::command(&mut reader).await.unwrap(),
                framing::Line::Command(line) if line == "MAIL FROM:<>"));
        }
    }

    struct StaticFlags(bool);
    impl submission::Flags for StaticFlags {
        fn enabled(&self, _key: &str) -> bool {
            self.0
        }
    }

    #[test]
    fn production_flags_enable_rules_and_vacation_without_any_client() {
        for enabled in [false, true] {
            let server = Server::new().with_flags(Arc::new(StaticFlags(enabled)));
            let effective = server.effective();
            assert!(
                effective.features.rules,
                "server-side rules must stay enabled when feature flags are {enabled}"
            );
            assert!(
                effective.features.vacation,
                "vacation auto-reply must stay enabled when feature flags are {enabled}"
            );
            assert_eq!(effective.greylisting, enabled);
        }
        let overridden = Server::new().with_delivery_features(DeliveryFeatures::default());
        assert!(!overridden.effective().features.rules);
        assert!(!overridden.effective().features.vacation);
    }

    #[test]
    fn skip_guc_updates_keep_rules_and_vacation_enabled_for_production() {
        let production = DeliveryFeatures {
            rules: true,
            vacation: true,
            journaling: true,
            retention: true,
            full_text_search: true,
            audit: true,
            external_first_time: true,
        };
        assert_eq!(
            delivery::skip_guc_updates(&production),
            vec![(WorkerSkipGuc::Fts, false)]
        );
        assert_eq!(
            delivery::skip_guc_updates(&DeliveryFeatures::default()),
            vec![
                (WorkerSkipGuc::Rules, true),
                (WorkerSkipGuc::Vacation, true),
                (WorkerSkipGuc::Journaling, true),
                (WorkerSkipGuc::Retention, true),
                (WorkerSkipGuc::Fts, true),
                (WorkerSkipGuc::Audit, true),
                (WorkerSkipGuc::ExternalSenderFirstTime, true),
            ]
        );
        let mixed = DeliveryFeatures {
            rules: true,
            vacation: true,
            journaling: true,
            retention: false,
            full_text_search: false,
            audit: true,
            external_first_time: false,
        };
        assert_eq!(
            delivery::skip_guc_updates(&mixed),
            vec![
                (WorkerSkipGuc::Retention, true),
                (WorkerSkipGuc::Fts, true),
                (WorkerSkipGuc::ExternalSenderFirstTime, true),
            ]
        );
    }
}
