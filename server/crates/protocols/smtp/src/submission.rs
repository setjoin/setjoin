//! SMTP submission (MSA, port 587): #501. AUTH only after STARTTLS, the shared threat gate (#420),
//! `PolicyGate` + `TxFactory` + `MailboxPrincipal` `SubmitCapability`
//! enforcement, envelope-from ownership, `smtp_submission_send` and the
//! post-commit event.
//!
//! Authentication post-checks, principal minting (`UserPrincipal`,
//! `MailboxPrincipal` -> `SubmitCapability`), sender authorization, and
//! user/mailbox reads run on `TxFactory` (`AppPool` / `setjoin_app`,
//! `NOBYPASSRLS`). Cross-mailbox submission, EWS evidence and pre-auth
//! credential/rate-limit bookkeeping run on `WorkerPool`.
pub use crate::oauth::{OAuthIdentity, OAuthVerifier};
use crate::{
    delivery::Failure,
    envelope::Envelope,
    framing, message,
    oauth::{Bearer, BearerMechanism},
    reducer_reply,
    submission_fence::SubmissionScope,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use serde_json::Value;
use setjoin_authz::{
    policy_gate::{self, GateDenial, ProtocolSurface},
    principals::{
        DelegatePermission, MailboxPrincipal, PrincipalError, SubmitCapability, TxFactory,
        UserPrincipal,
    },
    Authorized, Refusal,
};
use setjoin_mime as mime;
use setjoin_pg::{Type, WorkerPool, WorkerSkipGuc};
use setjoin_threat::{
    registry::{Closer, ProtocolSessionRegistry},
    tracker::{ConnTracker, UserSlot},
    ConnectionMeta, ThreatAction, ThreatGate,
};
use sha2::{Digest, Sha256};
use std::{io, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

/// `mailserver/auth` CloudEvents at each AUTH outcome (same seam as IMAP).
pub trait AuthWebhooks: Send + Sync {
    fn login<'a>(&'a self, email: &'a str, provider: &'a str, ip: &'a str) -> BoxFuture<'a, ()>;
    fn login_failed<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> BoxFuture<'a, ()>;
}
/// Post-commit `mail.sent` event; only reducer-derived subjects reach it.
pub trait SubmissionEvents: Send + Sync {
    fn sent<'a>(&'a self, user: i64, mailbox: i64, from: &'a str, to: &'a str)
        -> BoxFuture<'a, ()>;
}
/// Process-wide feature flags (`feature_toggles` with registry defaults).
pub trait Flags: Send + Sync {
    fn enabled(&self, key: &str) -> bool;
    /// Live protocol listener switch (`feature.smtp_inbound`, `feature.smtp_submission`).
    /// Defaults to `true` so pipeline test harnesses that only populate security/mail-auth
    /// flags do not inadvertently shut down SMTP accept loops.
    fn protocol_enabled(&self, _key: &str) -> bool {
        true
    }
}
impl<F: Fn(&str) -> bool + Send + Sync> Flags for F {
    fn enabled(&self, key: &str) -> bool {
        self(key)
    }
}

const MAX_RECIPIENTS: usize = 1000;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

enum Credential<'a> {
    Password(&'a str),
    Bearer(&'a Bearer<'a>),
}

pub struct Submission {
    ews_keys: Option<Arc<dyn crate::EwsApproverKeys>>,
    oauth: Option<Arc<dyn OAuthVerifier>>,
    db: WorkerPool,
    tx_factory: Option<TxFactory>,
    gate: Option<Arc<dyn ThreatGate>>,
    webhooks: Option<Arc<dyn AuthWebhooks>>,
    events: Option<Arc<dyn SubmissionEvents>>,
    flags: Arc<dyn Flags>,
    blobs: Option<Arc<dyn crate::RawBlobs>>,
    starttls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    max_connections: usize,
    users: ConnTracker,
    registry: Option<Arc<ProtocolSessionRegistry>>,
    passwords: setjoin_authz::basic::PasswordCache,
}

impl Submission {
    /// `Unwired` threat policy is only for fixtures. The
    /// gateway refuses to activate a listener without the shared gate and
    /// `TxFactory` (`with_tx_factory`).
    pub fn new(db: WorkerPool) -> Self {
        Self {
            db,
            ews_keys: None,
            tx_factory: None,
            oauth: None,
            gate: None,
            webhooks: None,
            events: None,
            flags: Arc::new(|_: &str| true),
            blobs: None,
            starttls: None,
            max_connections: 0,
            users: ConnTracker::default(),
            registry: None,
            passwords: setjoin_authz::basic::PasswordCache::new(),
        }
    }
    /// Resolve role-bound keys independently of the database evidence.
    /// Without a resolver, submissions touching protected targets defer.
    pub fn with_ews_approver_keys(mut self, keys: Arc<dyn crate::EwsApproverKeys>) -> Self {
        self.ews_keys = Some(keys);
        self
    }
    /// Attach a shared capability-gated [`TxFactory`] backed by `AppPool`
    /// (`setjoin_app`, `NOBYPASSRLS`) and encapsulated `AdminWorkerPool`
    /// (`setjoin_worker`, `BYPASSRLS`) for pre-auth verification, principal
    /// minting, and `SubmitCapability`.
    pub fn with_tx_factory(mut self, tx_factory: TxFactory) -> Self {
        self.tx_factory = Some(tx_factory);
        self
    }
    /// Whether `TxFactory` is wired.
    pub fn tx_factory_wired(&self) -> bool {
        self.tx_factory.is_some()
    }
    /// The fixed hash an unknown/disabled account is verified against, in the
    /// crypto profile's algorithm (`setjoin_identity::login::dummy_hash`).
    pub fn with_dummy_hash(mut self, hash: &'static str) -> Self {
        self.passwords = self.passwords.with_dummy_hash(hash);
        self
    }
    /// How many password hashes were spent on accounts that do not exist.
    pub fn dummy_verifications(&self) -> usize {
        self.passwords.dummy_verifications()
    }
    /// Enable bearer verification. Without a verifier all bearer attempts fail.
    pub fn with_oauth_verifier(mut self, verifier: Arc<dyn OAuthVerifier>) -> Self {
        self.oauth = Some(verifier);
        self
    }
    pub fn with_threat_gate(mut self, gate: Arc<dyn ThreatGate>) -> Self {
        self.gate = Some(gate);
        self
    }
    pub fn threat_enforced(&self) -> bool {
        self.gate.is_some()
    }
    pub fn with_auth_webhooks(mut self, sink: Arc<dyn AuthWebhooks>) -> Self {
        self.webhooks = Some(sink);
        self
    }
    pub fn webhooks_wired(&self) -> bool {
        self.webhooks.is_some()
    }
    pub fn with_events(mut self, events: Arc<dyn SubmissionEvents>) -> Self {
        self.events = Some(events);
        self
    }
    pub fn with_flags(mut self, flags: Arc<dyn Flags>) -> Self {
        self.flags = flags;
        self
    }
    pub fn with_blob_store(mut self, blobs: Arc<dyn crate::RawBlobs>) -> Self {
        self.blobs = Some(blobs);
        self
    }
    pub fn with_starttls(mut self, tls: Arc<tokio_rustls::rustls::ServerConfig>) -> Self {
        self.starttls = Some(tls);
        self
    }
    /// STARTTLS backed by `setjoin_tls::ReloadingPem` hot-reload.
    pub fn with_starttls_files(mut self, cert: PathBuf, key: PathBuf) -> Result<Self, String> {
        self.starttls = Some(crate::tls::server_config(&cert, &key)?);
        Ok(self)
    }
    /// `SetMaxConns`: 0 is unlimited; accepts wait for a slot like `LimitListener`.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }
    /// `SetPerUserMaxConns`: 0 or negative is unlimited.
    pub fn with_per_user_max(self, max: i64) -> Self {
        self.users.set_max(max);
        self
    }
    pub fn with_session_registry(mut self, registry: Arc<ProtocolSessionRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let slots = (self.max_connections > 0)
            .then(|| Arc::new(tokio::sync::Semaphore::new(self.max_connections)));
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            let permit = match &slots {
                Some(slots) => {
                    let acquired = tokio::select! {
                        _ = stop.changed() => break,
                        p = slots.clone().acquire_owned() => p,
                    };
                    acquired.ok()
                }
                None => None,
            };
            let conn = tokio::select! {
                _ = stop.changed() => break,
                Some(_) = sessions.join_next() => continue,
                conn = listener.accept() => conn,
            };
            let (socket, _) = match conn {
                Ok(c) => c,
                Err(_) => continue,
            };
            if !self.flags.protocol_enabled("feature.smtp_submission") {
                drop(socket);
                continue;
            }
            let server = self.clone();
            sessions.spawn(async move {
                let _permit = permit;
                let _ = server.session(socket).await;
            });
        }
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        Ok(())
    }

    fn starttls_config(&self) -> Result<Arc<tokio_rustls::rustls::ServerConfig>, String> {
        self.starttls.clone().ok_or_else(|| "no certificate".into())
    }

    fn feature(&self, key: &str) -> bool {
        self.flags.enabled(key)
    }

    async fn session(self: Arc<Self>, socket: TcpStream) -> io::Result<()> {
        let peer = socket.peer_addr()?;
        let (close_tx, mut close_rx) = watch::channel(false);
        let mut state = State::new(
            peer.ip().to_canonical().to_string(),
            Box::new(socket),
            Arc::new(close_tx),
        );
        // A registry revocation drops the whole session future, closing the socket.
        tokio::select! {
            r = self.commands(&mut state) => r,
            _ = close_rx.changed() => Ok(()),
        }
    }

    async fn commands(&self, c: &mut State) -> io::Result<()> {
        c.reply(220, "mailserver ESMTP submission ready").await?;
        loop {
            let line =
                match tokio::time::timeout(COMMAND_TIMEOUT, framing::command(&mut c.io)).await {
                    Err(_) => {
                        c.reply(421, "4.4.2 Connection timed out").await?;
                        return Ok(());
                    }
                    Ok(line) => match line {
                        Err(_) => return Ok(()),
                        Ok(framing::Line::Eof) => return Ok(()),
                        Ok(framing::Line::InvalidBdat) => {
                            c.reply(501, "Syntax error").await?;
                            return Ok(());
                        }
                        Ok(framing::Line::TooLong { auth }) => {
                            if auth {
                                c.clear_auth();
                            }
                            c.reply(500, "5.5.2 Line too long").await?;
                            continue;
                        }
                        Ok(framing::Line::Invalid { auth }) => {
                            if auth {
                                c.clear_auth();
                            }
                            c.reply(500, "5.5.2 Invalid command line").await?;
                            continue;
                        }
                        Ok(framing::Line::Command(line)) => line,
                    },
                };
            let (command, arg) = line.split_once(' ').unwrap_or((&line, ""));
            match command.to_ascii_uppercase().as_str() {
                "EHLO"
                    if arg.is_empty()
                        || arg.chars().any(|c| c.is_control() || c.is_whitespace()) =>
                {
                    c.reply(501, "Syntax error").await?;
                }
                "STARTTLS" | "RSET" | "DATA" | "QUIT" if command.len() != line.len() => {
                    c.reply(501, "Syntax error").await?;
                }
                "EHLO" => {
                    c.reset();
                    let auth = framing::AuthCapabilities::submission(c.tls, self.oauth.is_some());
                    let text = framing::ehlo(self.starttls.is_some() && !c.tls, auth);
                    c.write(text.as_bytes()).await?;
                }
                "STARTTLS" => {
                    if c.tls {
                        c.reply(503, "TLS already active").await?;
                        return Ok(());
                    }
                    if self.starttls.is_none() {
                        c.reply(503, "STARTTLS not available").await?;
                        return Ok(());
                    }
                    c.reply(220, "Ready to start TLS").await?;
                    let Ok(config) = self.starttls_config() else {
                        c.reply(454, "TLS not available due to server error")
                            .await?;
                        return Ok(());
                    };
                    // Discard buffered plaintext at the TLS boundary.
                    let stream = std::mem::replace(
                        &mut c.io,
                        BufReader::new(Box::new(tokio::io::join(
                            tokio::io::empty(),
                            tokio::io::sink(),
                        ))),
                    )
                    .into_inner();
                    let accepted = tokio::time::timeout(
                        Duration::from_secs(300),
                        tokio_rustls::TlsAcceptor::from(config).accept(stream),
                    )
                    .await;
                    let Ok(Ok(tls)) = accepted else {
                        return Ok(());
                    };
                    c.io = BufReader::new(Box::new(tls));
                    c.tls = true;
                    c.reset();
                }
                "AUTH" => {
                    if !c.tls {
                        c.reply(530, "Must issue STARTTLS first").await?;
                        return Ok(());
                    }
                    c.clear_auth();
                    self.auth(c, arg).await?;
                }
                "MAIL" | "RCPT" if c.partial.is_some() => {
                    c.write(framing::SEQUENCE.as_bytes()).await?
                }
                "MAIL" => self.mail(c, arg).await?,
                "RCPT" => self.rcpt(c, arg).await?,
                verb @ ("DATA" | "BDAT") => {
                    if !self.data(c, verb, arg).await? {
                        return Ok(());
                    }
                }
                "RSET" => {
                    c.reset();
                    c.reply(250, "OK").await?;
                }
                "QUIT" => {
                    c.reply(221, "Bye").await?;
                    return Ok(());
                }
                "NOOP" => c.reply(250, "OK").await?,
                _ => c.reply(500, "Command not recognized").await?,
            }
        }
    }

    // ---- AUTH ----------------------------------------------------------

    async fn auth(&self, c: &mut State, arg: &str) -> io::Result<()> {
        let mut fields = arg.split(' ');
        let mech = fields.next().unwrap_or_default();
        let response = fields.next().filter(|s| !s.is_empty());
        if mech.is_empty() || fields.next().is_some() || arg.chars().any(char::is_control) {
            return c.reply(501, "Syntax error").await;
        }
        match mech.to_ascii_uppercase().as_str() {
            mechanism @ ("XOAUTH2" | "OAUTHBEARER") if self.oauth.is_some() => {
                let Some(data) = c.initial_response(response).await? else {
                    return Ok(());
                };
                let Some(bearer) = Bearer::parse(mechanism, &data) else {
                    return c.reply(501, "Invalid bearer response").await;
                };
                self.authenticate(
                    c,
                    bearer.authzid.as_deref().unwrap_or_default(),
                    Credential::Bearer(&bearer),
                )
                .await
            }
            "PLAIN" => self.auth_plain(c, response).await,
            "LOGIN" if response.is_none() => self.auth_login(c).await,
            "LOGIN" => c.reply(501, "Syntax error").await,
            _ => c.reply(504, "Mechanism not supported").await,
        }
    }

    async fn auth_plain(&self, c: &mut State, response: Option<&str>) -> io::Result<()> {
        let Some(data) = c.initial_response(response).await? else {
            return Ok(());
        };
        // RFC 4616: optional authzid, non-empty authcid and non-empty password.
        let Ok(data) = std::str::from_utf8(&data) else {
            return c.reply(501, "Invalid PLAIN format").await;
        };
        let mut parts = data.split('\0');
        let (Some(authzid), Some(email), Some(password), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return c.reply(501, "Invalid PLAIN format").await;
        };
        if email.is_empty() || password.is_empty() {
            return c.reply(501, "Invalid PLAIN format").await;
        }
        if !authzid.is_empty() && authzid != email {
            return c.reply(501, "Authorization identity not supported").await;
        }
        self.authenticate(c, email, Credential::Password(password))
            .await
    }

    async fn auth_login(&self, c: &mut State) -> io::Result<()> {
        let Some(username) = c.login_field("VXNlcm5hbWU6").await? else {
            return Ok(());
        };
        let Some(password) = c.login_field("UGFzc3dvcmQ6").await? else {
            return Ok(());
        };
        self.authenticate(c, &username, Credential::Password(&password))
            .await
    }

    /// Persist the authentication outcome using a supported provider name.
    async fn log_event(
        &self,
        c: &mut State,
        user: Option<i64>,
        event: &str,
        provider: &str,
        email: &str,
        ip: &str,
    ) {
        let valid = matches!(
            provider,
            "app_password"
                | "basic"
                | "bcrypt"
                | "conditional_access"
                | "jwt"
                | "kerberos"
                | "ldap"
                | "rate_limit"
                | "threat"
                | "webauthn"
        );
        if !valid {
            return;
        }
        let email = (!email.is_empty()).then_some(email);
        let ip = (!ip.is_empty()).then_some(ip);
        let _ = c
            .query(
                &self.db,
                "INSERT INTO auth_event_log (user_id, event, provider, email, ip_address, details) \
                 VALUES ($1, $2, $3, $4, $5::text::inet, NULL)",
                &[
                    (&user, Type::INT8),
                    (&event, Type::TEXT),
                    (&provider, Type::TEXT),
                    (&email, Type::TEXT),
                    (&ip, Type::TEXT),
                ],
            )
            .await;
    }

    async fn webhook(&self, success: bool, email: &str, provider: &str, ip: &str) {
        if let Some(sink) = &self.webhooks {
            if success {
                sink.login(email, provider, ip).await;
            } else {
                sink.login_failed(email, provider, ip).await;
            }
        }
    }

    async fn authenticate(
        &self,
        c: &mut State,
        email: &str,
        credential: Credential<'_>,
    ) -> io::Result<()> {
        let authenticated_at = std::time::SystemTime::now();
        let ip = c.ip.clone();
        let mut meta = ConnectionMeta {
            source_ip: ip.clone(),
            username: email.to_string(),
            protocol: "smtp".into(),
            ..ConnectionMeta::default()
        };
        const TOO_MANY: &str = "4.7.0 Too many authentication attempts, try again later";
        const UNAVAILABLE: &str = "4.7.0 Authentication temporarily unavailable";
        if let Some(gate) = self.gate.clone() {
            let (action, delay) = gate.intercept(&meta).await;
            match action {
                ThreatAction::Reject => {
                    self.log_event(c, None, "login_failed", "threat", email, &ip)
                        .await;
                    return c.reply(454, UNAVAILABLE).await;
                }
                ThreatAction::Tarpitted => {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    self.log_event(c, None, "login_failed", "threat", email, &ip)
                        .await;
                    return c.reply(454, UNAVAILABLE).await;
                }
                ThreatAction::RateLimited => {
                    self.log_event(c, None, "login_failed", "rate_limit", email, &ip)
                        .await;
                    return c.reply(454, TOO_MANY).await;
                }
                ThreatAction::Allow => {}
            }
        }
        // Apply account and source counters independently of the gate.
        let ip_key = format!("ip:{ip}");
        let Ok(rows) = c
            .query(
                &self.db,
                "SELECT rate_limit_check($1, 10, 5, 30)",
                &[(&ip_key, Type::TEXT)],
            )
            .await
        else {
            return c.reply(454, "4.7.0 Temporary authentication failure").await;
        };
        if !matches!(rows.as_slice(), [row] if row.try_get::<_, bool>(0).ok() == Some(true)) {
            return c.reply(454, TOO_MANY).await;
        }

        if !email.is_empty() && !self.account_allowed(c, email).await {
            return c.reply(454, TOO_MANY).await;
        }

        let oauth = match credential {
            Credential::Bearer(bearer) => Some(bearer.mechanism),
            Credential::Password(_) => None,
        };
        let verified = match credential {
            Credential::Bearer(bearer) => {
                // An absent gate or verifier must never authorize a token.
                let identity = match &self.gate {
                    Some(_) => {
                        tokio::time::timeout(COMMAND_TIMEOUT, bearer.verify(self.oauth.as_deref()))
                            .await
                            .ok()
                            .flatten()
                    }
                    None => None,
                };
                let (Some(gate), Some(id)) = (&self.gate, identity) else {
                    return self.auth_failed(c, &meta, oauth).await;
                };
                // RFC 7628 permits an omitted authzid. Only the verifier can
                // supply this account for rate limiting and lockout checks.
                meta.username = id.email;
                if email.is_empty()
                    && (!self.account_allowed(c, &meta.username).await
                        || gate.check_account_lockout(&meta).await.0 != ThreatAction::Allow)
                {
                    return c.reply(454, TOO_MANY).await;
                }
                id.user_id
            }
            Credential::Password(password) => {
                // #393: shared TOTP refusal and constant-time dummy hashing.
                let Some(policy) = ProtocolSurface::SmtpSubmission.basic_policy() else {
                    return c.reply(454, "4.7.0 Temporary authentication failure").await;
                };
                let verdict = match self.tx_factory.as_ref() {
                    Some(tx) => {
                        setjoin_authz::basic::verify(tx, &self.passwords, email, password, policy)
                            .await
                    }
                    None => setjoin_authz::basic::Verdict::Refused,
                };
                match verdict {
                    setjoin_authz::basic::Verdict::AppPassword(account) => {
                        meta.app_password = true;
                        account.user_id
                    }
                    setjoin_authz::basic::Verdict::AccountPassword(account) => {
                        self.log_event(c, Some(account.user_id), "login", "bcrypt", email, &ip)
                            .await;
                        self.webhook(true, email, "bcrypt", &ip).await;
                        account.user_id
                    }
                    setjoin_authz::basic::Verdict::Refused => {
                        return self.auth_failed(c, &meta, oauth).await;
                    }
                }
            }
        };

        if let Some(gate) = &self.gate {
            gate.record_result(&meta, true, verified).await;
            meta.user_id = verified;
            let (action, reason) = gate.evaluate_post_auth(&mut meta).await;
            if action != ThreatAction::Allow {
                self.log_event(
                    c,
                    Some(verified),
                    "login_failed",
                    "conditional_access",
                    &meta.username,
                    &ip,
                )
                .await;
                return c
                    .reject_auth(oauth, &format!("5.7.0 Access blocked by policy: {reason}"))
                    .await;
            }
        }
        if meta.app_password {
            self.webhook(true, &meta.username, "app_password", &ip)
                .await;
        }
        self.admit(c, verified, &meta.username, authenticated_at, oauth)
            .await?;
        if c.authed && oauth.is_some() {
            self.log_event(c, Some(verified), "login", "jwt", &meta.username, &ip)
                .await;
            self.webhook(true, &meta.username, "jwt", &ip).await;
        }
        Ok(())
    }

    async fn account_allowed(&self, c: &mut State, email: &str) -> bool {
        let Ok(rows) = c
            .query(
                &self.db,
                "SELECT rate_limit_check('acct:' || lower($1), 5, 15, 60)",
                &[(&email, Type::TEXT)],
            )
            .await
        else {
            return false;
        };
        matches!(rows.as_slice(), [row] if row.try_get::<_, bool>(0).ok() == Some(true))
    }

    async fn auth_failed(
        &self,
        c: &mut State,
        meta: &ConnectionMeta,
        oauth: Option<BearerMechanism>,
    ) -> io::Result<()> {
        let provider = if oauth.is_some() { "jwt" } else { "bcrypt" };
        self.log_event(
            c,
            None,
            "login_failed",
            provider,
            &meta.username,
            &meta.source_ip,
        )
        .await;
        self.webhook(false, &meta.username, provider, &meta.source_ip)
            .await;
        if let Some(gate) = &self.gate {
            if meta.username.is_empty() {
                gate.record_ip_failure(meta).await;
            } else {
                gate.record_result(meta, false, 0).await;
            }
        }
        c.reject_auth(oauth, "Authentication failed").await
    }

    /// Unified PolicyGate post-auth checks, sealed `UserPrincipal` /
    /// `MailboxPrincipal` minting + `SubmitCapability` proof, per-user slot
    /// (release-then-acquire), revocation registry registration, then 235.
    async fn admit(
        &self,
        c: &mut State,
        user: i64,
        email: &str,
        authenticated_at: std::time::SystemTime,
        oauth: Option<BearerMechanism>,
    ) -> io::Result<()> {
        let client_ip = c.ip.clone();
        let (authorized, user_principal) = match self
            .policy_gate_mint_principals(&client_ip, user, email)
            .await
        {
            Ok(principals) => principals,
            Err(reason) => {
                c.clear_auth();
                return c.reject_auth(oauth, reason).await;
            }
        };
        // Wave 1.4 (#542) security fix: release any previous slot on re-AUTH
        // before acquiring the new identity's slot.
        c.slot = None;
        match self.users.try_acquire(user) {
            Ok(slot) => {
                c.slot = Some(slot);
            }
            Err(()) => {
                c.clear_auth();
                return c.reply(550, "Too many connections from this account").await;
            }
        }
        c.authed = true;
        c.authorized = Some(authorized);
        c.user_principal = Some(user_principal);
        c.submit_cap = None;
        c.registry_release = None;
        if let Some(registry) = &self.registry {
            c.registry_release = Some(registry.register(user, authenticated_at, c.closer.clone()));
        }
        c.reply(235, "Authentication successful").await
    }

    /// Unified PolicyGate post-auth enforcement + principal minting for SMTP
    /// submission (#542, #546c): durable `session_revocations` (`scope='all'`),
    /// `feature.device_lockdown`, `check_user_app_entitlement(user, 'mail')`,
    /// primary mailbox `mailbox_lifecycle_access_allowed`, and live
    /// `MailboxPrincipal::require_submit()` verification on `AppPool`.
    async fn policy_gate_mint_principals(
        &self,
        client_ip: &str,
        user: i64,
        email: &str,
    ) -> Result<(Authorized, UserPrincipal), &'static str> {
        let Some(tx_factory) = self.tx_factory.as_ref() else {
            return Err("5.7.0 Authentication verification unavailable");
        };
        if let Err(denial) = policy_gate::check_protocol_post_auth(
            tx_factory.app_pool(),
            ProtocolSurface::SmtpSubmission,
            user,
        )
        .await
        {
            return Err(match denial {
                GateDenial::SessionRevoked => "5.7.0 Session revoked",
                GateDenial::ProtocolDisabled(_) => {
                    "5.7.0 SMTP submission disabled by administrator"
                }
                GateDenial::DeviceLockdown => "5.7.0 Device not enrolled",
                GateDenial::EntitlementDenied(_) => "5.7.0 Mail access disabled by policy",
                GateDenial::NoPrimaryMailbox | GateDenial::MailboxBlocked => {
                    "5.7.0 Mailbox access suspended"
                }
                _ => "5.7.0 Authentication verification unavailable",
            });
        }
        let authorized = setjoin_authz::authorize_basic_member_on_pool(
            tx_factory.app_pool(),
            user,
            email.to_owned(),
        )
        .await
        .map_err(|refusal| match refusal {
            Refusal::Revoked => "5.7.0 Session revoked",
            Refusal::NoPrimaryMailbox | Refusal::MailboxBlocked => "5.7.0 Mailbox access suspended",
            Refusal::Guest | Refusal::GuestInactive => "5.7.0 Mail access disabled by policy",
            _ => "5.7.0 Authentication verification unavailable",
        })?;
        let user_principal = tx_factory
            .mint_user_from_authorized(&authorized, client_ip)
            .await
            .map_err(|_| "5.7.0 Authentication verification unavailable")?;
        let primary_mailbox = tx_factory
            .mint_primary_mailbox_from_authorized(&authorized, client_ip)
            .await
            .map_err(|err| match err {
                PrincipalError::MailboxBlocked | PrincipalError::Forbidden(_) => {
                    "5.7.0 Mailbox access suspended"
                }
                PrincipalError::GuestRefused => "5.7.0 Mail access disabled by policy",
                _ => "5.7.0 Authentication verification unavailable",
            })?;
        primary_mailbox
            .require_submit()
            .map_err(|_| "5.7.0 Mailbox access suspended")?;
        Ok((authorized, user_principal))
    }

    // ---- envelope ------------------------------------------------------

    async fn mail(&self, c: &mut State, arg: &str) -> io::Result<()> {
        if !c.authed {
            return c.reply(530, "Authentication required").await;
        }
        c.reset();
        let envelope = match Envelope::mail(arg) {
            Ok(mail) => mail,
            Err(error) => return c.write(error.reply().as_bytes()).await,
        };
        let (Some(tx_factory), Some(authorized), Some(user_principal)) = (
            self.tx_factory.as_ref(),
            c.authorized.as_ref(),
            c.user_principal.as_ref(),
        ) else {
            return c
                .reply(553, "Envelope-from address not authorized for this user")
                .await;
        };
        // Recheck the primary mailbox lifecycle and mint its SubmitCapability.
        let Ok(mb_principal) = tx_factory
            .mint_primary_mailbox_from_authorized(authorized, &c.ip)
            .await
        else {
            return c
                .reply(553, "Envelope-from address not authorized for this user")
                .await;
        };
        let Ok(submit_cap) = mb_principal.require_submit() else {
            return c
                .reply(553, "Envelope-from address not authorized for this user")
                .await;
        };
        let user = submit_cap.actor().get();
        let selected = submission_address(tx_factory, user_principal, user, &envelope.from).await;
        let Some((_, _, mode, grant)) = selected.filter(|(_, _, mode, _)| mode != "send_on_behalf")
        else {
            return c
                .reply(553, "Envelope-from address not authorized for this user")
                .await;
        };
        c.envelope = envelope;
        c.mail_grant = if mode == "owner" { None } else { grant };
        c.submit_cap = Some(submit_cap);
        c.reply(250, "OK").await
    }

    async fn rcpt(&self, c: &mut State, arg: &str) -> io::Result<()> {
        if !c.authed {
            return c.reply(530, "Authentication required").await;
        }
        let recipient = match c.envelope.rcpt(arg) {
            Ok(recipient) => recipient,
            Err(error) => return c.write(error.reply().as_bytes()).await,
        };
        if c.envelope.from.is_empty() {
            return c.reply(503, "Need MAIL before RCPT").await;
        }
        if c.envelope.to.len() >= MAX_RECIPIENTS {
            return c.reply(452, "Too many recipients").await;
        }
        c.envelope.accept(recipient);
        c.reply(250, "OK").await
    }

    /// Returns false when the connection must close.
    async fn data(&self, c: &mut State, verb: &str, arg: &str) -> io::Result<bool> {
        // BDAT has no 354 handshake. Never resume command parsing after
        // refusing a chunk whose payload can already be on the wire.
        if !c.authed {
            c.reply(530, "Authentication required").await?;
            return Ok(verb != "BDAT");
        }
        let transfer = match framing::Transfer::parse(verb, arg, &c.envelope, c.partial.as_ref()) {
            Ok(transfer) => transfer,
            Err(reply) => {
                c.write(reply.as_bytes()).await?;
                return Ok(verb != "BDAT");
            }
        };
        if c.envelope.from.is_empty() || c.envelope.to.is_empty() {
            c.reply(503, "Need MAIL and RCPT before DATA").await?;
            return Ok(verb != "BDAT");
        }
        // Submission has its own connection limits and message cap.
        let unlimited = Arc::new(tokio::sync::Semaphore::new(
            tokio::sync::Semaphore::MAX_PERMITS,
        ));
        let body = match transfer
            .receive(&mut c.io, unlimited, &mut c.partial)
            .await?
        {
            framing::Received::Close => return Ok(false),
            framing::Received::More => return Ok(true),
            framing::Received::Complete(body) => body,
        };
        if let Some(error) = body.line_error(c.envelope.binary()) {
            c.reset();
            c.write(error.as_bytes()).await?;
            return Ok(true);
        }
        let result = self
            .submit(c, body.bytes, |bytes| {
                use ring::rand::SecureRandom;
                ring::rand::SystemRandom::new().fill(bytes)
            })
            .await?;
        c.reset();
        if result {
            c.reply(250, "OK").await?;
        }
        Ok(true)
    }

    async fn submission_settings(
        &self,
        tx: &mut setjoin_pg::WorkerTx,
        attachments: Option<&str>,
        suppress_vacation: bool,
    ) -> Result<(), Failure> {
        for (key, guc) in [
            ("feature.dlp", WorkerSkipGuc::Dlp),
            ("feature.journaling", WorkerSkipGuc::Journaling),
            ("feature.retention", WorkerSkipGuc::Retention),
        ] {
            tx.set_skip_guc(guc, !self.feature(key))
                .await
                .map_err(Failure::FenceDatabase)?;
        }
        tx.set_skip_guc(WorkerSkipGuc::Fts, false)
            .await
            .map_err(Failure::FenceDatabase)?;
        if suppress_vacation {
            tx.set_skip_guc(WorkerSkipGuc::Vacation, true)
                .await
                .map_err(Failure::FenceDatabase)?;
        }
        if let Some(json) = attachments {
            tx.set_smtp_dlp_attachments(json)
                .await
                .map_err(Failure::FenceDatabase)?;
        }
        Ok(())
    }

    /// True only when the send reducer committed. Every failure replies itself.
    async fn submit(
        &self,
        c: &mut State,
        data: Vec<u8>,
        fill_message_id: fn(&mut [u8]) -> Result<(), ring::error::Unspecified>,
    ) -> io::Result<bool> {
        let mut msg = data;
        let Some(headers) = message::Headers::parse(&msg) else {
            c.reply(554, "5.6.0 Invalid message headers").await?;
            return Ok(false);
        };
        // Check the original wire headers for RFC 6531, not decoded words.
        // BINARYMIME permits arbitrary body octets but does not imply SMTPUTF8.
        if !c.envelope.smtp_utf8
            && msg
                .split_inclusive(|&b| b == b'\n')
                .take_while(|line| *line != b"\r\n" && *line != b"\n")
                .any(|line| !line.is_ascii())
        {
            c.reply(554, "5.6.9 SMTPUTF8 required for UTF-8 headers")
                .await?;
            return Ok(false);
        }
        let subject = headers.subject;
        let mut from_addr = headers.from;
        let Some(sender) = message::submission_sender(&msg).filter(|_| !from_addr.is_empty())
        else {
            c.reply(554, "5.6.0 Invalid message headers").await?;
            return Ok(false);
        };
        let suppress_vacation = crate::delivery::suppress_vacation(&msg);
        let message_id = match ensure_message_id(&mut msg, headers.message_id, fill_message_id) {
            Ok(id) => id,
            Err(reply) => {
                c.write(reply.as_bytes()).await?;
                return Ok(false);
            }
        };
        if mime::extract_header(&msg, "Date").is_empty() {
            let date = jiff::Timestamp::now()
                .to_zoned(jiff::tz::TimeZone::system())
                .strftime("%a, %d %b %Y %H:%M:%S %z");
            let mut prefixed = format!("Date: {date}\r\n").into_bytes();
            prefixed.extend_from_slice(&msg);
            msg = prefixed;
        }
        let (Some(tx_factory), Some(user_principal), Some(submit_cap)) = (
            self.tx_factory.as_ref(),
            c.user_principal.as_ref(),
            c.submit_cap.as_ref(),
        ) else {
            c.reply(451, "4.3.0 Mailbox temporarily unavailable")
                .await?;
            return Ok(false);
        };
        let user = submit_cap.actor().get();
        let Some((target, auth_email, mut mode, grant)) =
            submission_address(tx_factory, user_principal, user, &from_addr).await
        else {
            c.reply(550, "5.7.1 Sender not authorized").await?;
            return Ok(false);
        };
        let envelope_from = &c.envelope.from;
        if mode != "owner" && c.mail_grant.is_none() {
            mode = "send_on_behalf".to_owned();
        }
        if (mode == "send_as"
            && (!from_addr.eq_ignore_ascii_case(envelope_from)
                || c.mail_grant != grant
                || sender.is_some()))
            || (mode != "send_as"
                && (c.mail_grant.is_some()
                    || sender
                        .as_ref()
                        .is_some_and(|s| !s.eq_ignore_ascii_case(&auth_email))))
        {
            c.reply(550, "5.7.1 Sender not authorized").await?;
            return Ok(false);
        }
        let (Some(authorized), Ok(target)) = (
            c.authorized.as_ref(),
            setjoin_contracts::ids::MailboxId::new(target),
        ) else {
            c.reply(550, "5.7.1 Sender not authorized").await?;
            return Ok(false);
        };
        let Some(cap) = tx_factory
            .mint_mailbox_from_authorized(authorized, target, &c.ip)
            .await
            .ok()
            .and_then(|mb| submission_capability(&mb, &mode))
        else {
            c.reply(550, "5.7.1 Sender not authorized").await?;
            return Ok(false);
        };
        let mailbox = cap.mailbox().get();
        let delegated = mode != "owner";
        let header_from = from_addr.clone();
        if delegated {
            msg = message::delegated_wire(
                &msg,
                &from_addr,
                (mode == "send_on_behalf").then_some(auth_email.as_str()),
            );
            from_addr = envelope_from.clone();
        } else if !from_addr.eq_ignore_ascii_case(&auth_email) && sender.is_none() {
            let mut prefixed = format!("Sender: <{auth_email}>\r\n").into_bytes();
            prefixed.extend_from_slice(&msg);
            msg = prefixed;
        }
        let in_reply_to = headers.in_reply_to;
        let references = headers.references;
        let to_addrs = headers.to;
        let cc_addrs = headers.cc;
        let bcc_addrs = headers.bcc;
        let dlp_attachments = message::attachments(&msg);
        msg = message::strip_bcc_headers(&msg);
        let has_attachments = !dlp_attachments.is_empty()
            || msg
                .windows(31)
                .any(|w| w == b"Content-Disposition: attachment");
        let raw_ref = format!("blobs/{}", hex(&Sha256::digest(&msg)));

        if let Some(blobs) = &self.blobs {
            if blobs.put(&raw_ref, &msg).await.is_err() {
                c.reply(451, "4.3.0 Temporary storage failure").await?;
                return Ok(false);
            }
        }
        let attachments =
            (!dlp_attachments.is_empty()).then(|| Value::Array(dlp_attachments).to_string());
        let requires_binarymime = c.envelope.binary();
        let envelope = Value::from(c.envelope.to.clone()).to_string();
        let (body_text, body_html) = message::body(&msg);
        let size = msg.len() as i64;
        let none: Option<&str> = None;
        let scope = SubmissionScope {
            actor: user,
            primary: submit_cap.mailbox().get(),
            mailbox,
            selector: &from_addr,
            mode: &mode,
            envelope: &envelope,
            raw_ref: &raw_ref,
        };
        let mut retried = false;
        let (tx, result) = loop {
            if retried {
                // Re-mint on the app pool only after releasing the failed
                // worker transaction. Never rewrite MIME under a new grant.
                let fresh = tx_factory
                    .mint_mailbox_from_authorized(authorized, target, &c.ip)
                    .await
                    .ok()
                    .and_then(|mb| submission_capability(&mb, &mode));
                if fresh.as_ref() != Some(&cap) {
                    c.write(reducer_reply::TEMPORARY.as_bytes()).await?;
                    return Ok(false);
                }
            }
            let Ok(mut tx) = self
                .db
                .begin_read_committed_write_bounded_with(
                    Duration::from_secs(30),
                    Some(Duration::from_secs(30)),
                    Some(Duration::from_secs(3)),
                )
                .await
            else {
                c.reply(554, "5.3.0 Internal error").await?;
                return Ok(false);
            };
            let attempt = async {
                self.submission_settings(&mut tx, attachments.as_deref(), suppress_vacation)
                    .await?;
                // Recheck the live actor, selector, grants and all routing on
                // each attempt before either send wrapper can lock its sender.
                let reservation = scope.reserve(&mut tx, self.ews_keys.as_deref()).await?;
                tx.set_smtp_submission_transfer(&raw_ref, &message_id, requires_binarymime)
                    .await
                    .map_err(Failure::FenceDatabase)?;
                let rows = if delegated {
                    tx.query(
                        "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled \
                         FROM public.smtp_submit_resolved($1,$2,$3,$4,$5,$6::text::jsonb,$7::text::jsonb,$8,$9,$10,$11,$12,$13,$14,$15::text::jsonb,$16,$17,$18,$19)",
                        &[
                            (&user, Type::INT8),
                            (&mailbox, Type::INT8),
                            (&raw_ref, Type::TEXT),
                            (&message_id, Type::TEXT),
                            (&from_addr, Type::TEXT),
                            (&to_addrs, Type::TEXT),
                            (&cc_addrs, Type::TEXT),
                            (&subject, Type::TEXT),
                            (&in_reply_to, Type::TEXT),
                            (&references, Type::TEXT),
                            (&body_text, Type::TEXT),
                            (&body_html, Type::TEXT),
                            (&size, Type::INT8),
                            (&has_attachments, Type::BOOL),
                            (&envelope, Type::TEXT),
                            (&mode, Type::TEXT),
                            (&header_from, Type::TEXT),
                            (&auth_email, Type::TEXT),
                            (&c.mail_grant, Type::TEXT),
                        ],
                    )
                    .await
                } else {
                    tx.query(
                        "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled \
                         FROM public.smtp_submission_send($1,$2,$3,$4,$5,$6::text::jsonb,$7::text::jsonb,$8::text::jsonb,$9,$10,$11,$12,$13,$14,$15,$16::text::timestamptz,$17::text::jsonb)",
                        &[
                            (&user, Type::INT8),
                            (&mailbox, Type::INT8),
                            (&raw_ref, Type::TEXT),
                            (&message_id, Type::TEXT),
                            (&from_addr, Type::TEXT),
                            (&to_addrs, Type::TEXT),
                            (&cc_addrs, Type::TEXT),
                            (&bcc_addrs, Type::TEXT),
                            (&subject, Type::TEXT),
                            (&in_reply_to, Type::TEXT),
                            (&references, Type::TEXT),
                            (&body_text, Type::TEXT),
                            (&body_html, Type::TEXT),
                            (&size, Type::INT8),
                            (&has_attachments, Type::BOOL),
                            (&none, Type::TEXT),
                            (&envelope, Type::TEXT),
                        ],
                    )
                    .await
                }
                .map_err(Failure::Database)?;
                let [row] = rows.as_slice() else {
                    return Err(Failure::Other);
                };
                let result = crate::DataResult::decode(row).ok_or(Failure::Other)?;
                reservation.finish(&mut tx, &scope, &result).await?;
                Ok(result)
            }
            .await;
            match attempt {
                Ok(result) => break (tx, result),
                Err(error) => {
                    let rolled_back = tx.rollback().await.is_ok();
                    if retry_submission(&error, rolled_back, retried) {
                        retried = true;
                        continue;
                    }
                    let reply = match error {
                        Failure::Database(error) => reducer_reply::submission(&error),
                        Failure::Other => "554 5.3.0 Internal error\r\n",
                        _ => reducer_reply::TEMPORARY,
                    };
                    c.write(reply.as_bytes()).await?;
                    return Ok(false);
                }
            }
        };
        // A receipt failure or either side of a lost COMMIT is never replayed.
        if crate::accept_data(tx, setjoin_pg::MailEffect::SmtpSubmission)
            .await
            .is_err()
        {
            c.reply(554, "5.3.0 Internal error").await?;
            return Ok(false);
        }
        // Post-commit fence (#551): if an orphan cleaner raced between initial PUT and
        // acquiring the commit advisory lock, re-PUT from memory now that the live row is committed.
        // Never treat a failed HEAD as "object exists" and never acknowledge 250 OK if re-PUT fails.
        if let Some(blobs) = &self.blobs {
            let needs_reput = match blobs.exists(&raw_ref).await {
                Ok(true) => false,
                Ok(false) | Err(_) => true,
            };
            if needs_reput && blobs.put(&raw_ref, &msg).await.is_err() {
                c.reply(451, "4.3.0 Temporary storage failure").await?;
                return Ok(false);
            }
        }
        if result.message.is_some() && !result.enrolled {
            if let (Some(events), Some(user), Some(mailbox)) =
                (&self.events, result.subject_user, result.subject_mailbox)
            {
                for rcpt in &c.envelope.to {
                    events.sent(user, mailbox, &from_addr, rcpt).await;
                }
            }
        }
        Ok(true)
    }
}

fn retry_submission(error: &Failure, rolled_back: bool, retried: bool) -> bool {
    rolled_back
        && !retried
        && match error {
            Failure::Changed => true,
            Failure::Database(e) => matches!(e.sqlstate.as_deref(), Some("40P01" | "40001")),
            Failure::FenceDatabase(e) => e.sqlstate.as_deref() == Some("40P01"),
            _ => false,
        }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;

// The target's grants can change between address lookup and DATA admission.
fn submission_capability(mb: &MailboxPrincipal, mode: &str) -> Option<SubmitCapability> {
    let cap = mb.require_submit().ok()?;
    match mode {
        "owner" if mb.authority().is_owner() => Some(cap),
        "send_as" if cap.can_send_as() => Some(cap),
        "send_on_behalf" if mb.authority().has(DelegatePermission::SendOnBehalf) => Some(cap),
        _ => None,
    }
}

async fn submission_address(
    tx: &TxFactory,
    principal: &UserPrincipal,
    user: i64,
    address: &str,
) -> Option<(i64, String, String, Option<String>)> {
    let rows = tx
        .run_user_read_pipelined(
            principal,
            "SELECT mb.id,u.email,CASE WHEN mb.user_id=$2 THEN 'owner' ELSE g.permission END,g.instance \
             FROM public.mailboxes mb JOIN public.users u ON u.id=$2 AND u.enabled \
             LEFT JOIN LATERAL (SELECT d.permission, d.grant_instance::text AS instance FROM public.mailbox_delegates d \
                 WHERE d.mailbox_id=mb.id AND d.user_id=$2 AND d.permission IN ('send_as','send_on_behalf') \
                 ORDER BY CASE d.permission WHEN 'send_as' THEN 1 ELSE 2 END LIMIT 1) g ON true \
             WHERE (mb.user_id=$2 OR g.permission IS NOT NULL) AND mb.enabled AND mailbox_lifecycle_access_allowed(mb.id) \
             AND (lower(mb.email)=lower($1) OR EXISTS (SELECT 1 FROM aliases a WHERE a.mailbox_id=mb.id AND lower(a.email)=lower($1)))",
            &[(&address, Type::TEXT), (&user, Type::INT8)],
        )
        .await
        .ok()?;
    let [row] = rows.as_slice() else { return None };
    Some((
        row.try_get(0).ok()?,
        row.try_get(1).ok()?,
        row.try_get(2).ok()?,
        row.try_get(3).ok()?,
    ))
}

struct State {
    ip: String,
    io: BufReader<BoxStream>,
    tls: bool,
    authed: bool,
    authorized: Option<Authorized>,
    user_principal: Option<UserPrincipal>,
    submit_cap: Option<SubmitCapability>,
    mail_grant: Option<String>,
    envelope: Envelope,
    partial: Option<framing::Body>,
    slot: Option<UserSlot>,
    registry_release: Option<setjoin_threat::registry::SessionRelease>,
    closer: Closer,
}

impl State {
    fn new(ip: String, stream: BoxStream, closer: Closer) -> Self {
        Self {
            ip,
            io: BufReader::new(stream),
            tls: false,
            authed: false,
            authorized: None,
            user_principal: None,
            submit_cap: None,
            mail_grant: None,
            envelope: Envelope::default(),
            partial: None,
            slot: None,
            registry_release: None,
            closer,
        }
    }

    fn clear_auth(&mut self) {
        self.reset();
        self.authed = false;
        self.authorized = None;
        self.user_principal = None;
        self.slot = None;
        self.registry_release = None;
    }
    fn reset(&mut self) {
        self.envelope = Envelope::default();
        self.partial = None;
        self.submit_cap = None;
        self.mail_grant = None;
    }
    async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let stream = self.io.get_mut();
        stream.write_all(bytes).await?;
        stream.flush().await
    }
    async fn reply(&mut self, code: u16, text: &str) -> io::Result<()> {
        self.write(format!("{code} {text}\r\n").as_bytes()).await
    }

    async fn reject_auth(
        &mut self,
        oauth: Option<BearerMechanism>,
        reason: &str,
    ) -> io::Result<()> {
        if let Some(mechanism) = oauth {
            let json = match mechanism {
                BearerMechanism::OAuthBearer => r#"{"status":"invalid_token","schemes":"bearer"}"#,
                BearerMechanism::XOAuth2 => r#"{"status":"401","schemes":"bearer"}"#,
            };
            // RFC 7628 and XOAUTH2 finish the failed SASL exchange with one
            // client response. Never dispatch that line as an SMTP command.
            let Some(ack) = self
                .continuation(&STANDARD.encode(json), "Invalid bearer acknowledgement")
                .await?
            else {
                return Ok(());
            };
            match (mechanism, ack.as_str()) {
                (BearerMechanism::OAuthBearer, "AQ==") | (BearerMechanism::XOAuth2, "") => {}
                (_, "*") => return self.reply(501, "Authentication cancelled").await,
                _ => return self.reply(501, "Invalid bearer acknowledgement").await,
            }
        }
        // Policy diagnostics must fit one RFC 5321 reply line, including CRLF.
        if reason.len() > 512 - b"535 \r\n".len()
            || !reason.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
        {
            return self.reply(535, "Authentication failed").await;
        }
        self.reply(535, reason).await
    }

    /// None means the exchange already received its final error reply.
    async fn continuation(&mut self, challenge: &str, invalid: &str) -> io::Result<Option<String>> {
        self.reply(334, challenge).await?;
        match tokio::time::timeout(COMMAND_TIMEOUT, framing::command(&mut self.io)).await {
            Ok(Ok(framing::Line::Command(line))) => return Ok(Some(line)),
            Ok(Ok(framing::Line::TooLong { .. })) => {
                self.reply(500, "5.5.6 Authentication exchange line is too long")
                    .await?;
            }
            Ok(Ok(framing::Line::Invalid { .. } | framing::Line::InvalidBdat)) => {
                self.reply(501, invalid).await?;
            }
            Ok(Ok(framing::Line::Eof)) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        }
        Ok(None)
    }

    async fn initial_response(&mut self, response: Option<&str>) -> io::Result<Option<Vec<u8>>> {
        let encoded = match response {
            Some(text) => text.to_owned(),
            None => match self.continuation("", "Invalid base64").await? {
                Some(line) => line,
                None => return Ok(None),
            },
        };
        let Ok(data) = STANDARD.decode(encoded) else {
            self.reply(501, "Invalid base64").await?;
            return Ok(None);
        };
        Ok(Some(data))
    }

    async fn login_field(&mut self, challenge: &str) -> io::Result<Option<String>> {
        let Some(line) = self
            .continuation(challenge, "Invalid LOGIN response")
            .await?
        else {
            return Ok(None);
        };
        let field = STANDARD
            .decode(line)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|s| !s.is_empty() && !s.contains('\0'));
        if field.is_none() {
            self.reply(501, "Invalid LOGIN response").await?;
        }
        Ok(field)
    }

    /// Worker-pool query helper for pre-auth and submission bookkeeping.
    async fn query(
        &mut self,
        db: &WorkerPool,
        sql: &str,
        params: &[setjoin_pg::Param<'_>],
    ) -> Result<Vec<setjoin_pg::Row>, String> {
        crate::worker_query(db, sql, params).await
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The MIME decoder returns the first unfolded value and treats a blank
/// field like a missing one. Track its complete wire span so a replacement
/// never leaves a second field or a continuation attached to another header.
fn ensure_message_id(
    raw: &mut Vec<u8>,
    supplied: String,
    fill: impl FnOnce(&mut [u8]) -> Result<(), ring::error::Unspecified>,
) -> Result<String, &'static str> {
    const INVALID: &str = "554 5.6.0 Invalid message headers\r\n";
    let mut field: Option<std::ops::Range<usize>> = None;
    let mut start = 0;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        if line == b"\n" || line == b"\r\n" {
            break;
        }
        let end = start + line.len();
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if start == 0 {
                return Err(INVALID);
            }
            if let Some(span) = field.as_mut().filter(|span| span.end == start) {
                span.end = end;
            }
        } else if line
            .get(..b"Message-ID:".len())
            .is_some_and(|name| name.eq_ignore_ascii_case(b"Message-ID:"))
        {
            if field.is_some() {
                return Err(INVALID);
            }
            field = Some(start..end);
        }
        start = end;
    }
    if !supplied.trim_ascii().is_empty() {
        return field.map(|_| supplied).ok_or(INVALID);
    }
    let mut token = [0u8; 8];
    fill(&mut token).map_err(|_| reducer_reply::TEMPORARY)?;
    let id = format!("<{}@{}>", hex(&token), local_hostname());
    let header = format!("Message-ID: {id}\r\n");
    let span = field.unwrap_or(0..0);
    raw.try_reserve_exact(header.len().saturating_sub(span.len()))
        .map_err(|_| reducer_reply::TEMPORARY)?;
    raw.splice(span, header.bytes());
    Ok(id)
}

fn local_hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.ends_with('.') && rustls_pki_types::DnsName::try_from(h.as_str()).is_ok())
        .unwrap_or_else(|| "localhost".into())
}

#[cfg(test)]
#[path = "submission_wire_tests.rs"]
mod submission_wire_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    fn authenticated_stream() -> (Submission, State, tokio::io::DuplexStream) {
        let pool = WorkerPool::from_dsn("application_name=setjoin-smtp-test", 1).unwrap();
        let (peer, stream) = tokio::io::duplex(1024);
        let mut state = State::new(
            String::new(),
            Box::new(stream),
            Arc::new(watch::channel(false).0),
        );
        state.authed = true;
        state.tls = true;
        (Submission::new(pool), state, peer)
    }

    #[tokio::test]
    async fn malformed_commands_preserve_the_chunked_transaction() {
        let (server, mut state, mut peer) = authenticated_stream();
        state.envelope = Envelope::mail("FROM:<a@example.test> BODY=BINARYMIME").unwrap();
        state.partial = Some(framing::Body::default());
        let commands = [
            "EHLO",
            "EHLO a b",
            "EHLO a\x01b",
            "RSET extra",
            "DATA ",
            "STARTTLS extra",
            "QUIT extra",
        ];
        for command in commands {
            peer.write_all(format!("{command}\r\n").as_bytes())
                .await
                .unwrap();
        }
        peer.write_all(b"NOOP\r\nQUIT\r\n").await.unwrap();
        peer.shutdown().await.unwrap();
        server.commands(&mut state).await.unwrap();
        assert!(state.partial.is_some());
        assert!(state.envelope.binary());
        assert_eq!(state.envelope.from, "a@example.test");
        drop(state);
        let mut replies = String::new();
        peer.read_to_string(&mut replies).await.unwrap();
        assert_eq!(
            replies,
            format!(
                "220 mailserver ESMTP submission ready\r\n{}250 OK\r\n221 Bye\r\n",
                "501 Syntax error\r\n".repeat(commands.len())
            )
        );
    }

    #[tokio::test]
    async fn raw_utf8_headers_require_smtputf8_for_data_and_binary_bdat() {
        let raw = "From: a@example.test\r\nSubject: folded\r\n\tcafé\r\n\r\nbody\r\n";
        for (verb, options) in [("DATA", "BODY=8BITMIME"), ("BDAT", "BODY=BINARYMIME")] {
            let (server, mut state, mut peer) = authenticated_stream();
            state.envelope = Envelope::mail(&format!("FROM:<a@example.test> {options}")).unwrap();
            let rcpt = state.envelope.rcpt("TO:<b@example.test>").unwrap();
            state.envelope.accept(rcpt);
            peer.write_all(raw.as_bytes()).await.unwrap();
            let arg = if verb == "DATA" {
                peer.write_all(b".\r\n").await.unwrap();
                String::new()
            } else {
                format!("{} LAST", raw.len())
            };
            peer.shutdown().await.unwrap();
            assert!(server.data(&mut state, verb, &arg).await.unwrap());
            assert!(state.envelope.from.is_empty() && state.envelope.to.is_empty());
            assert!(state.partial.is_none() && state.authed);
            drop(state);
            let mut replies = String::new();
            peer.read_to_string(&mut replies).await.unwrap();
            let rejection = "554 5.6.9 SMTPUTF8 required for UTF-8 headers\r\n";
            if verb == "DATA" {
                assert_eq!(
                    replies,
                    format!("354 Start mail input; end with <CRLF>.<CRLF>\r\n{rejection}")
                );
            } else {
                assert_eq!(replies, rejection);
            }
        }
    }

    #[test]
    fn only_one_replay_after_confirmed_rollback_and_never_for_a_head_conflict() {
        let error = |code: &str| setjoin_pg::StatementFailure {
            sqlstate: Some(code.into()),
            message: String::new(),
            hint: None,
        };
        for failure in [
            Failure::Changed,
            Failure::Database(error("40P01")),
            Failure::Database(error("40001")),
            Failure::FenceDatabase(error("40P01")),
        ] {
            assert!(retry_submission(&failure, true, false));
            assert!(!retry_submission(&failure, false, false));
            assert!(!retry_submission(&failure, true, true));
        }
        for failure in [
            Failure::Fence,
            Failure::FenceDatabase(error("40001")),
            Failure::Database(error("55P03")),
            Failure::Database(error("BZ003")),
            Failure::Other,
        ] {
            assert!(!retry_submission(&failure, true, false));
        }
    }

    #[tokio::test]
    async fn full_access_never_supplies_smtp_send_as() {
        use futures_util::FutureExt;
        use setjoin_conformance::{fixture, harness::Db};
        use setjoin_contracts::ids::MailboxId;

        let Some(db) = Db::for_case("full_access_never_supplies_smtp_send_as") else {
            return;
        };
        let owner = db.connect().await.unwrap();
        let pool = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).unwrap();
        let tx = TxFactory::new(pool);
        let actor = fixture::account(&owner, "smtp-delegate").await.unwrap();
        let target = fixture::account(&owner, "smtp-target").await.unwrap();
        let outcome = std::panic::AssertUnwindSafe(async {
            let email = async |mailbox: i64| {
                owner
                    .query_one("SELECT email FROM mailboxes WHERE id = $1", &[&mailbox])
                    .await
                    .unwrap()
                    .get::<_, String>(0)
            };
            let auth = setjoin_authz::authorize_basic_member_on_pool(
                tx.app_pool(),
                actor.user,
                email(actor.mailbox).await,
            )
            .await
            .unwrap();
            let ip = "127.0.0.1";
            let user = tx.mint_user_from_authorized(&auth, ip).await.unwrap();
            let address = email(target.mailbox).await;
            let mailbox = MailboxId::new(target.mailbox).unwrap();

            // Grants accumulate. Check the lookup and independently try the
            // send-as wire mode against the freshly minted target principal.
            for (permission, expected_mode, can_send_as, can_send_on_behalf) in [
                ("full_access", None, false, false),
                ("send_on_behalf", Some("send_on_behalf"), false, true),
                ("send_as", Some("send_as"), true, true),
            ] {
                owner
                    .execute(
                        "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
                         VALUES ($1, $2, $3, $4)",
                        &[&target.mailbox, &actor.user, &permission, &target.user],
                    )
                    .await
                    .unwrap();
                let selected = submission_address(&tx, &user, actor.user, &address).await;
                assert_eq!(selected.as_ref().map(|row| row.2.as_str()), expected_mode);
                let mb = tx
                    .mint_mailbox_from_authorized(&auth, mailbox, ip)
                    .await
                    .unwrap();
                assert_eq!(submission_capability(&mb, "send_as").is_some(), can_send_as);
                assert_eq!(
                    submission_capability(&mb, "send_on_behalf").is_some(),
                    can_send_on_behalf
                );
            }
        })
        .catch_unwind()
        .await;
        owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
                &[&target.mailbox, &actor.user],
            )
            .await
            .unwrap();
        fixture::remove(&owner, &target).await.unwrap();
        fixture::remove(&owner, &actor).await.unwrap();
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    async fn bearer_failure_waits_for_one_ack_before_535() {
        for (mechanism, frame, status, ack, expected) in [
            (
                "OAUTHBEARER",
                "n,,\x01auth=Bearer refused\x01\x01",
                "invalid_token",
                "AQ==",
                "535 Authentication failed\r\n",
            ),
            (
                "XOAUTH2",
                "user=u\x01auth=Bearer refused\x01\x01",
                "401",
                "",
                "535 Authentication failed\r\n",
            ),
            (
                "OAUTHBEARER",
                "n,,\x01auth=Bearer refused\x01\x01",
                "invalid_token",
                "",
                "501 Invalid bearer acknowledgement\r\n",
            ),
            (
                "XOAUTH2",
                "user=u\x01auth=Bearer refused\x01\x01",
                "401",
                "AQ==",
                "501 Invalid bearer acknowledgement\r\n",
            ),
        ] {
            let bearer = Bearer::parse(mechanism, frame.as_bytes()).unwrap();
            let (client, stream) = tokio::io::duplex(1024);
            let mut peer = BufReader::new(client);
            let mut state = State::new(
                String::new(),
                Box::new(stream),
                Arc::new(watch::channel(false).0),
            );
            {
                let mut rejection = std::pin::pin!(
                    state.reject_auth(Some(bearer.mechanism), "Authentication failed")
                );
                assert!(futures_util::poll!(&mut rejection).is_pending());
                let mut line = String::new();
                peer.read_line(&mut line).await.unwrap();
                let encoded = line
                    .strip_prefix("334 ")
                    .unwrap()
                    .strip_suffix("\r\n")
                    .unwrap();
                let json: Value =
                    serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
                assert_eq!(
                    json,
                    serde_json::json!({"status": status, "schemes": "bearer"})
                );
                assert!(peer.buffer().is_empty());
                peer.get_mut()
                    .write_all(format!("{ack}\r\nNOOP\r\n").as_bytes())
                    .await
                    .unwrap();
                rejection.await.unwrap();
            }
            let mut line = String::new();
            peer.read_line(&mut line).await.unwrap();
            assert_eq!(line, expected);
            assert!(matches!(framing::command(&mut state.io).await.unwrap(),
                framing::Line::Command(command) if command == "NOOP"));
        }
    }

    #[tokio::test]
    async fn rejected_auth_lines_clear_the_login_and_pending_chunks() {
        let oversized = format!("AUTH PLAIN {}\r\n", "A".repeat(4096));
        for (line, reason) in [
            (b"aUtH PLAIN \xff\r\n".as_slice(), "Invalid command line"),
            (b"AUTH LOGIN\n".as_slice(), "Invalid command line"),
            (b"AUTH\n".as_slice(), "Invalid command line"),
            (b"AUTH\r\r\n".as_slice(), "Invalid command line"),
            (oversized.as_bytes(), "Line too long"),
        ] {
            let (server, mut state, mut peer) = authenticated_stream();
            state.envelope = Envelope::mail("FROM:<a@example.test>").unwrap();
            state.partial = Some(framing::Body::default());
            let input = [line, b"RCPT TO:<b@example.test>\r\nNOOP\r\nQUIT\r\n"].concat();
            let (result, sent) = tokio::join!(server.commands(&mut state), peer.write_all(&input));
            sent.unwrap();
            result.unwrap();
            assert!(!state.authed && state.partial.is_none() && state.envelope.from.is_empty());
            drop(state);
            let mut replies = String::new();
            peer.read_to_string(&mut replies).await.unwrap();
            assert_eq!(
                replies,
                format!(
                    "220 mailserver ESMTP submission ready\r\n500 5.5.2 {reason}\r\n\
                     530 Authentication required\r\n250 OK\r\n221 Bye\r\n"
                )
            );
        }
    }

    #[tokio::test]
    async fn oversized_auth_continuations_reject_once_and_preserve_noop() {
        for (auth, challenges, invalid) in [
            ("AUTH PLAIN\r\n", "334 \r\n", "Invalid base64"),
            (
                "AUTH LOGIN\r\n",
                "334 VXNlcm5hbWU6\r\n",
                "Invalid LOGIN response",
            ),
            (
                "AUTH LOGIN\r\ndQ==\r\n",
                "334 VXNlcm5hbWU6\r\n334 UGFzc3dvcmQ6\r\n",
                "Invalid LOGIN response",
            ),
        ] {
            let (server, mut state, mut peer) = authenticated_stream();
            let input = format!(
                "{auth}{}\r\n{auth}{}\r\nNOOP\r\nQUIT\r\n",
                "!".repeat(4096),
                "A".repeat(4097)
            );
            let (result, sent) = tokio::join!(
                server.commands(&mut state),
                peer.write_all(input.as_bytes())
            );
            sent.unwrap();
            result.unwrap();
            assert!(!state.authed);
            drop(state);
            let mut replies = String::new();
            peer.read_to_string(&mut replies).await.unwrap();
            assert_eq!(
                replies,
                format!(
                    "220 mailserver ESMTP submission ready\r\n{challenges}501 {invalid}\r\n\
                     {challenges}500 5.5.6 Authentication exchange line is too long\r\n\
                     250 OK\r\n221 Bye\r\n"
                )
            );
        }
    }

    #[tokio::test]
    async fn oversized_bearer_ack_ends_the_exchange_without_a_second_reply() {
        let (_, mut state, mut peer) = authenticated_stream();
        let input = format!("{}\r\nNOOP\r\n", "A".repeat(4097));
        let (result, sent) = tokio::join!(
            state.reject_auth(Some(BearerMechanism::OAuthBearer), "Authentication failed"),
            peer.write_all(input.as_bytes())
        );
        sent.unwrap();
        result.unwrap();
        assert!(matches!(framing::command(&mut state.io).await.unwrap(),
            framing::Line::Command(command) if command == "NOOP"));
        drop(state);
        let mut replies = String::new();
        peer.read_to_string(&mut replies).await.unwrap();
        let (challenge, reply) = replies.split_once("\r\n").unwrap();
        assert!(challenge.starts_with("334 "));
        assert_eq!(
            reply,
            "500 5.5.6 Authentication exchange line is too long\r\n"
        );
    }

    #[tokio::test]
    async fn password_failure_sends_535_without_a_continuation() {
        let (client, stream) = tokio::io::duplex(1024);
        let mut peer = BufReader::new(client);
        let mut state = State::new(
            String::new(),
            Box::new(stream),
            Arc::new(watch::channel(false).0),
        );
        peer.get_mut().write_all(b"NOOP\r\n").await.unwrap();
        state
            .reject_auth(None, "Authentication failed")
            .await
            .unwrap();
        let mut line = String::new();
        peer.read_line(&mut line).await.unwrap();
        assert_eq!(line, "535 Authentication failed\r\n");
        assert!(matches!(framing::command(&mut state.io).await.unwrap(),
            framing::Line::Command(command) if command == "NOOP"));
    }

    #[tokio::test]
    async fn auth_failure_keeps_policy_diagnostics_within_one_reply_line() {
        let max = "x".repeat(506);
        let oversized = "x".repeat(507);
        for (reason, expected) in [
            (max.as_str(), max.as_str()),
            (oversized.as_str(), "Authentication failed"),
            ("blocked\r\nextra", "Authentication failed"),
            ("blocked\0", "Authentication failed"),
        ] {
            let (_, mut state, mut peer) = authenticated_stream();
            state.reject_auth(None, reason).await.unwrap();
            drop(state);
            let mut replies = String::new();
            peer.read_to_string(&mut replies).await.unwrap();
            assert_eq!(replies, format!("535 {expected}\r\n"));
        }
    }

    #[tokio::test]
    async fn disabled_bearer_mechanisms_do_not_consume_the_next_command() {
        for mechanism in ["XOAUTH2", "OAUTHBEARER"] {
            for response in ["", " ="] {
                let (server, mut state, mut peer) = authenticated_stream();
                let commands = format!("AUTH {mechanism}{response}\r\nNOOP\r\nQUIT\r\n");
                peer.write_all(commands.as_bytes()).await.unwrap();
                peer.shutdown().await.unwrap();
                server.commands(&mut state).await.unwrap();
                assert!(!state.authed);
                drop(state);
                let mut replies = String::new();
                peer.read_to_string(&mut replies).await.unwrap();
                assert_eq!(
                    replies,
                    "220 mailserver ESMTP submission ready\r\n\
                     504 Mechanism not supported\r\n250 OK\r\n221 Bye\r\n"
                );
            }
        }
    }

    #[tokio::test]
    async fn pre_tls_bearer_auth_is_refused_before_sasl_and_database_access() {
        // The lazy pool has no endpoint. This exchange must never need a connection.
        let pool = WorkerPool::from_dsn("application_name=setjoin-smtp-test", 1).unwrap();
        let server = Arc::new(Submission::new(pool));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        for mechanism in ["XOAUTH2", "OAUTHBEARER"] {
            let mut peer = BufReader::new(
                TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap(),
            );
            let (socket, _) = listener.accept().await.unwrap();
            let task = tokio::spawn(server.clone().session(socket));
            let mut line = String::new();
            peer.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("220 "));
            peer.get_mut()
                .write_all(format!("AUTH {mechanism}\r\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            peer.read_line(&mut line).await.unwrap();
            assert_eq!(line, "530 Must issue STARTTLS first\r\n");
            drop(peer);
            task.await.unwrap().unwrap();
        }
    }
}
