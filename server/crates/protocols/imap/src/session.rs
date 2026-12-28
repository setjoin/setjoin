//! One connection's command loop (`handleConn`) and the session-level commands.
use crate::{
    auth,
    conn::{Conn, Io, LineError, READ_TIMEOUT},
    messages::{operation_id, FetchRow, Range},
    registry::SessionRelease,
    tracker::UserSlot,
    Server, TlsMode,
};
use setjoin_authz::principals::{
    MailboxPrincipal, MutateCapability, ReadCapability, TxFactory, UserPrincipal,
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId},
};
use setjoin_pg::{MailboxTx, ReadOnly, StatementFailure, Type};
use sha2::{Digest as _, Sha256};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::timeout};

const HANDSHAKE: Duration = Duration::from_secs(30);

type BlobRead = futures_util::future::BoxFuture<'static, Result<Vec<u8>, String>>;
pub(crate) type BlobReader = dyn Fn(String, usize) -> BlobRead + Send + Sync;

impl Server {
    /// Bind a reader to this listener. The host enforces the supplied limit
    /// while streaming. FETCH validates the selected membership and digest.
    pub fn with_blob_reader(
        mut self,
        read: impl Fn(String, usize) -> BlobRead + Send + Sync + 'static,
    ) -> Self {
        self.blob_reader = Some(Arc::new(read));
        self
    }
}

pub(crate) struct Session {
    pub(crate) server: Arc<Server>,
    pub(crate) conn: Conn,
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) secure: bool,
    pub(crate) authed: bool,
    pub(crate) user_id: i64,
    pub(crate) user_email: String,
    pub(crate) client_ip: String,
    pub(crate) user_principal: Option<UserPrincipal>,
    pub(crate) principal: Option<MailboxPrincipal>,
    pub(crate) release: Option<UserSlot>,
    pub(crate) session_release: Option<SessionRelease>,
    pub(crate) close_tx: Arc<watch::Sender<bool>>,
    pub(crate) close_rx: watch::Receiver<bool>,
    pub(crate) selected: String,
    pub(crate) mailbox_id: i64,
    pub(crate) tag_id: i64,
    pub(crate) read_only: bool,
    pub(crate) use_membership_uid: bool,
    pub(crate) rev2_enabled: bool,
    pub(crate) condstore_enabled: bool,
    pub(crate) qresync_enabled: bool,
    pub(crate) selected_highest_modseq: Option<i64>,
    pub(crate) out: Vec<u8>,
}

pub(crate) async fn handle(server: Arc<Server>, socket: tokio::net::TcpStream) {
    let peer = socket.peer_addr().ok();
    let io = if server.mode == TlsMode::Implicit {
        let Some(tls) = server.tls.clone() else {
            return;
        };
        match timeout(
            HANDSHAKE,
            tokio_rustls::TlsAcceptor::from(tls).accept(socket),
        )
        .await
        {
            Ok(Ok(stream)) => Io::Tls(Box::new(stream)),
            _ => return,
        }
    } else {
        Io::Plain(socket)
    };
    new_session(server, io, peer).run().await;
}

fn new_session(server: Arc<Server>, io: Io, peer: Option<SocketAddr>) -> Session {
    let (close_tx, close_rx) = watch::channel(false);
    Session {
        secure: server.mode == TlsMode::Implicit,
        server,
        conn: Conn::new(io),
        peer,
        authed: false,
        user_id: 0,
        user_email: String::new(),
        client_ip: String::new(),
        user_principal: None,
        principal: None,
        release: None,
        session_release: None,
        close_tx: Arc::new(close_tx),
        close_rx,
        selected: String::new(),
        mailbox_id: 0,
        tag_id: 0,
        read_only: false,
        use_membership_uid: false,
        rev2_enabled: false,
        condstore_enabled: false,
        qresync_enabled: false,
        selected_highest_modseq: None,
        out: Vec::new(),
    }
}

/// Split arguments without collapsing spaces inside a quoted password.
pub(crate) fn split_args(args: &str) -> Vec<&str> {
    let b = args.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        if b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
        } else {
            while i < b.len() && b[i] != b' ' && b[i] != b'\t' {
                i += 1;
            }
        }
        out.push(&args[start..i]);
    }
    out
}

pub(crate) fn canonical_mailbox(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "Inbox".into()
    } else {
        name.into()
    }
}

/// Split an IMAP command line into `(tag, cmd, raw_args)` while preserving
/// repeated internal whitespace in `raw_args` (e.g. quoted LOGIN passwords
/// containing consecutive spaces, #224).
pub(crate) fn split_command_line(line: &str) -> Option<(&str, &str, &str)> {
    let (tag, rest) = line.split_once(' ')?;
    let rest = rest.trim_start_matches(' ');
    let (cmd, args) = rest.split_once(' ').unwrap_or((rest, ""));
    (!cmd.is_empty()).then_some((tag, cmd, args.trim_start_matches(' ')))
}

/// RFC 9051 tag = 1*<any ASTRING-CHAR except "+">. Invalid tags cannot
/// safely be echoed as the first token in a tagged completion.
fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\+".contains(&b))
}

struct QResyncSelectSnapshot {
    total: i64,
    uid_validity: i64,
    next_uid: i64,
    mailbox_max_uid: i64,
    use_membership_uid: bool,
    highest_modseq: i64,
    delta: Option<QResyncDelta>,
}

struct QResyncDelta {
    rows: Vec<FetchRow>,
    vanished: Vec<i64>,
    resync_required: bool,
    aligned_floor: i64,
}

impl Session {
    pub(crate) fn reply(&mut self, tag: &str, msg: &str) {
        self.out
            .extend_from_slice(format!("{tag} {msg}\r\n").as_bytes());
    }

    pub(crate) async fn flush(&mut self) -> bool {
        if *self.close_rx.borrow() {
            self.out.clear();
            return false;
        }
        let out = std::mem::take(&mut self.out);
        out.is_empty() || self.conn.write_all(&out).await.is_ok()
    }

    pub(crate) fn capabilities(&self) -> String {
        let mut caps = String::from("IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE ESEARCH");
        if self.authed {
            caps.push_str(" CONDSTORE QRESYNC");
        } else if self.secure && self.server.auth_hooks.is_some() {
            caps.push_str(" AUTH=XOAUTH2 AUTH=OAUTHBEARER");
        }
        if self.server.mailbox_changes.is_some() {
            caps.push_str(" IDLE");
        }
        if !self.secure && self.server.tls.is_some() {
            caps.push_str(" STARTTLS");
        }
        if !self.secure && self.server.mode != TlsMode::None {
            caps.push_str(" LOGINDISABLED");
        }
        caps
    }

    pub(crate) fn reject_plaintext_auth(&mut self, tag: &str) -> bool {
        if self.server.mode != TlsMode::None && !self.secure {
            self.reply(tag, "NO [PRIVACYREQUIRED] Must issue STARTTLS first");
            return true;
        }
        false
    }

    /// Every identity transition runs this before the new identity is installed.
    /// IMAP4rev2, CONDSTORE and QRESYNC persist across mailbox selections
    /// within the same authenticated session.
    pub(crate) fn reset_selected(&mut self) {
        self.selected.clear();
        self.mailbox_id = 0;
        self.tag_id = 0;
        self.read_only = false;
        self.use_membership_uid = false;
        self.selected_highest_modseq = None;
    }

    /// Persist CONDSTORE activation for the remainder of the session (RFC 7162 §3.1).
    /// On first activation while a mailbox is already selected, emits the untagged
    /// `* OK [HIGHESTMODSEQ <n>] Highest` response code.
    pub(crate) async fn activate_condstore(&mut self) {
        let was_enabled = self.condstore_enabled;
        self.condstore_enabled = true;
        if !was_enabled && self.selected_mailbox() {
            if let Some(hms) = self.read_highest_modseq().await {
                self.selected_highest_modseq = Some(hms);
                self.reply("*", &format!("OK [HIGHESTMODSEQ {hms}] Highest"));
            }
        }
    }

    async fn read_highest_modseq(&self) -> Option<i64> {
        let tx_factory = self.tx_factory()?;
        let read_cap = self.read_cap()?;
        let mailbox = read_cap.mailbox().get();
        let mut tx = tx_factory
            .begin_mailbox_read_repeatable(&read_cap)
            .await
            .ok()?;
        let snapshot = async {
            crate::messages::require_live_folder(&mut tx, self.tag_id).await?;
            tx.query(
                "SELECT imap_mailbox_highestmodseq($1)::bigint",
                &[(&mailbox, Type::INT8)],
            )
            .await
        }
        .await;
        tx.finish().await.ok()?;
        let rows = snapshot.ok()?;
        rows.first()?
            .try_get::<_, Option<i64>>(0)
            .ok()?
            .map(|v| v.max(1))
    }

    fn enable(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        // Validate the whole list before changing any connection state.
        if args.is_empty()
            || !args
                .bytes()
                .all(|b| b == b' ' || (b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b)))
        {
            self.reply(tag, "BAD Invalid ENABLE capabilities");
            return;
        }
        let mut enabled = Vec::<&'static str>::new();
        let mut saw_rev2 = false;
        let mut saw_condstore = false;
        let mut saw_qresync = false;
        for token in args.split_ascii_whitespace() {
            match token.to_ascii_uppercase().as_str() {
                "IMAP4REV2" => saw_rev2 = true,
                "QRESYNC" => {
                    saw_qresync = true;
                    saw_condstore = true;
                }
                "CONDSTORE" => {
                    saw_condstore = true;
                }
                _ => {}
            }
        }
        if saw_rev2 {
            self.rev2_enabled = true;
            enabled.push("IMAP4rev2");
        }
        if saw_qresync {
            self.qresync_enabled = true;
            self.condstore_enabled = true;
            enabled.push("QRESYNC");
            enabled.push("CONDSTORE");
        } else if saw_condstore {
            self.condstore_enabled = true;
            enabled.push("CONDSTORE");
        }
        if !enabled.is_empty() {
            self.reply("*", &format!("ENABLED {}", enabled.join(" ")));
        }
        self.reply(tag, "OK ENABLE completed");
    }

    async fn next_line(&mut self) -> Option<Vec<u8>> {
        let mut closed = self.close_rx.clone();
        tokio::select! {
            _ = async { let _ = closed.wait_for(|v| *v).await; } => None,
            line = timeout(READ_TIMEOUT, self.conn.read_line()) => match line {
                Ok(Ok(line)) => Some(line),
                Ok(Err(LineError::TooLong)) => {
                    self.reply("*", "BAD line too long");
                    self.flush().await;
                    None
                }
                _ => None,
            },
        }
    }

    /// Continuation line of AUTHENTICATE (`readLineLimited`). Returns `Err(LineError::TooLong)`
    /// or `Err(LineError::Closed)` so the caller can reject oversized lines and close the
    /// connection rather than parsing trailing bytes as new commands (#224).
    pub(crate) async fn continuation(&mut self) -> Result<Vec<u8>, LineError> {
        self.continuation_limited(crate::conn::MAX_LINE).await
    }

    pub(crate) async fn continuation_limited(
        &mut self,
        limit: usize,
    ) -> Result<Vec<u8>, LineError> {
        if !self.flush().await {
            return Err(LineError::Closed);
        }
        let mut closed = self.close_rx.clone();
        let line = tokio::select! {
            _ = async { let _ = closed.wait_for(|v| *v).await; } => return Err(LineError::Closed),
            line = timeout(READ_TIMEOUT, self.conn.read_line_limited(limit)) => line,
        };
        match line {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(LineError::Closed),
        }
    }

    async fn run(&mut self) {
        let greeting = format!("OK [CAPABILITY {}] mailserver ready", self.capabilities());
        self.reply("*", &greeting);
        if !self.flush().await {
            return;
        }
        loop {
            let Some(raw) = self.next_line().await else {
                return;
            };
            let Some(line) = std::str::from_utf8(&raw)
                .ok()
                .and_then(|line| line.strip_suffix("\r\n"))
            else {
                self.reply("*", "BAD Invalid command");
                if !self.flush().await {
                    return;
                }
                continue;
            };
            let line = line.trim_matches(' ');
            if line.is_empty() {
                continue;
            }
            if line.contains(['\0', '\r']) || !valid_tag(line.split(' ').next().unwrap_or_default())
            {
                self.reply("*", "BAD Invalid command");
                if !self.flush().await {
                    return;
                }
                continue;
            }
            let Some((tag, raw_cmd, args)) = split_command_line(line) else {
                let tag = line.split_whitespace().next().unwrap_or("*");
                self.reply(tag, "BAD Command not understood");
                if !self.flush().await {
                    return;
                }
                continue;
            };
            let cmd = raw_cmd.to_ascii_uppercase();
            let mut quit = false;
            match cmd.as_str() {
                "CAPABILITY" => {
                    let caps = format!("CAPABILITY {}", self.capabilities());
                    self.reply("*", &caps);
                    self.reply(tag, "OK CAPABILITY completed");
                }
                "NOOP" => self.reply(tag, "OK NOOP completed"),
                "LOGOUT" => {
                    self.reply("*", "BYE Logging out");
                    self.reply(tag, "OK LOGOUT completed");
                    quit = true;
                }
                "LOGIN" => auth::login(self, tag, args).await,
                "AUTHENTICATE" => {
                    if !auth::authenticate(self, tag, args).await {
                        return;
                    }
                }
                "SELECT" | "EXAMINE" => self.select(tag, &cmd, args).await,
                "LSUB" => self.reply(tag, "OK LSUB completed"),
                "NAMESPACE" => {
                    self.reply("*", "NAMESPACE ((\"\" \"/\")) NIL NIL");
                    self.reply(tag, "OK NAMESPACE completed");
                }
                "SUBSCRIBE" | "UNSUBSCRIBE" => self.reply(tag, &format!("OK {cmd} completed")),
                "ID" => self.reply(tag, "OK ID completed"),
                "ENABLE" => self.enable(tag, args),
                "UNSELECT" => {
                    self.reply("*", "OK [CLOSED] Previous mailbox closed");
                    self.reset_selected();
                    self.reply(tag, "OK UNSELECT completed");
                }
                "STARTTLS" => {
                    if !self.starttls(tag).await {
                        return;
                    }
                }
                "FETCH" => self.fetch(tag, args, false).await,
                "SEARCH" => self.search(tag, false, args).await,
                "STORE" => self.store(tag, false, args).await,
                "UID" => self.uid_command(tag, args).await,
                "LIST" => self.list(tag).await,
                "STATUS" => self.status(tag, args).await,
                "EXPUNGE" => self.expunge(tag).await,
                "CLOSE" => self.close(tag).await,
                "CREATE" => self.create(tag, args).await,
                "DELETE" => self.delete(tag, args).await,
                "RENAME" => self.rename(tag, args).await,
                "MOVE" => self.transfer(tag, args, false, true).await,
                "COPY" => self.transfer(tag, args, false, false).await,
                "APPEND" => {
                    if !self.append(tag, args).await {
                        return;
                    }
                }
                "IDLE" => {
                    if !self.idle(tag).await {
                        return;
                    }
                }
                _ => self.reply(tag, "BAD Command not implemented"),
            }
            if !self.flush().await || quit {
                return;
            }
        }
    }

    /// Returns false when the connection must end (failed upgrade).
    async fn starttls(&mut self, tag: &str) -> bool {
        if self.secure {
            self.reply(tag, "BAD TLS is already active");
            return true;
        }
        if self.authed {
            self.reply(tag, "BAD STARTTLS is not permitted after authentication");
            return true;
        }
        let Some(tls) = self.server.tls.clone() else {
            self.reply(tag, "NO STARTTLS not available");
            return true;
        };
        self.reply(tag, "OK Begin TLS negotiation now");
        if !self.flush().await {
            return false;
        }
        self.conn.discard_buffered();
        let Io::Plain(socket) = std::mem::replace(&mut self.conn.io, Io::Upgrading) else {
            return false;
        };
        match timeout(
            HANDSHAKE,
            tokio_rustls::TlsAcceptor::from(tls).accept(socket),
        )
        .await
        {
            Ok(Ok(stream)) => {
                self.conn.io = Io::Tls(Box::new(stream));
                self.secure = true;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn tx_factory(&self) -> Option<&TxFactory> {
        Some(&self.server.tx_factory)
    }

    pub(crate) fn user_principal(&self) -> Option<&UserPrincipal> {
        self.user_principal.as_ref()
    }

    pub(crate) fn read_cap(&self) -> Option<ReadCapability> {
        self.principal.as_ref()?.require_read().ok()
    }

    pub(crate) fn mutate_cap(&self) -> Option<MutateCapability> {
        self.principal.as_ref()?.require_mutate().ok()
    }

    pub(crate) fn mailbox_envelope(
        &self,
        cap: &MutateCapability,
        payload: &[u8],
    ) -> CommandEnvelope<()> {
        let generation = self
            .principal
            .as_ref()
            .map_or(Generation(1), MailboxPrincipal::generation);
        self.mailbox_envelope_for_generation(cap, generation, payload)
    }

    fn mailbox_envelope_for_generation(
        &self,
        cap: &MutateCapability,
        generation: Generation,
        payload: &[u8],
    ) -> CommandEnvelope<()> {
        CommandEnvelope {
            operation: operation_id(cap.actor().get()),
            authority: AuthorityKey {
                actor: cap.actor(),
                scope: ResourceScope::Mailbox(cap.mailbox()),
                generation,
            },
            binding: setjoin_db::lifecycle::accepted_contract(),
            payload_digest: Digest(Sha256::digest(payload).into()),
            command: (),
        }
    }

    /// Resolve a `MutateCapability` + matching `CommandEnvelope` for `mailbox_id`.
    /// Reuses the currently bound session principal when it already targets `mailbox_id`,
    /// otherwise mints a temporary `MailboxPrincipal` via `TxFactory::mint_capability_mailbox`
    /// so cross-mailbox `APPEND` (before `SELECT`, or targeting another owned mailbox)
    /// enforces ownership and RLS against the destination mailbox.
    pub(crate) async fn mutate_cap_for(
        &self,
        mailbox_id: i64,
        payload: &[u8],
    ) -> Option<(MutateCapability, CommandEnvelope<()>)> {
        if let Some(p) = self.principal.as_ref() {
            if p.mailbox().get() == mailbox_id {
                let cap = p.require_mutate().ok()?;
                let env = self.mailbox_envelope_for_generation(&cap, p.generation(), payload);
                return Some((cap, env));
            }
        }
        let tx_factory = self.tx_factory()?;
        let actor = ActorId::new(self.user_id).ok()?;
        let mb = MailboxId::new(mailbox_id).ok()?;
        let principal = tx_factory
            .mint_capability_mailbox(actor, mb, &self.user_email, &self.client_ip)
            .await
            .ok()?;
        let cap = principal.require_mutate().ok()?;
        let env = self.mailbox_envelope_for_generation(&cap, principal.generation(), payload);
        Some((cap, env))
    }

    async fn select(&mut self, tag: &str, cmd: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        if !self.selected.is_empty() {
            self.reply("*", "OK [CLOSED] Previous mailbox closed");
        }
        // RFC 9051 6.3.2: a failed SELECT leaves nothing selected.
        self.reset_selected();
        let req = match parse_select_args(args) {
            Ok(req) => req,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        if req.qresync.is_some() && !self.qresync_enabled {
            self.reply(tag, "BAD QRESYNC requires ENABLE QRESYNC");
            return;
        }
        let folder = req.folder;
        if folder.is_empty() {
            self.reply(tag, "NO No such mailbox");
            return;
        }
        self.read_only = cmd == "EXAMINE";
        if let Some(qr) = req.qresync {
            self.select_with_qresync(tag, folder, qr).await;
            return;
        }
        let (Some(tx_factory), Some(user_principal)) =
            (self.tx_factory().cloned(), self.user_principal().cloned())
        else {
            self.selected.clear();
            self.reply(tag, "NO No such mailbox");
            return;
        };
        // Run SELECT/EXAMINE tag lookup under UserPrincipal (app.current_user_id only)
        // so secondary owned mailboxes remain visible under V287 FORCE RLS on `tags`.
        // NULLIF(t.imap_name, '') prevents SELECT "" from matching an empty alias (#224).
        let rows = tx_factory
            .run_user_read_pipelined(
                &user_principal,
                "SELECT t.id, t.mailbox_id, COALESCE(t.total_count, 0)::bigint, \
                 COALESCE(t.unread_count, 0)::bigint, \
                 COALESCE(t.imap_uid_validity, 0)::bigint, COALESCE(t.imap_uid_next, 1)::bigint, \
                 COALESCE((imap_membership_uid_readiness(t.id)->>'ready')::boolean,FALSE), \
                 (COALESCE(m.jmap_email_state, 0) + 1)::bigint \
                 FROM tags t JOIN mailboxes m ON m.id = t.mailbox_id \
                 WHERE m.user_id = $1 AND (t.name = $2 OR NULLIF(t.imap_name, '') = $2) \
                   AND t.imap_expose = TRUE LIMIT 1",
                &[(&self.user_id, Type::INT8), (&folder, Type::TEXT)],
            )
            .await;
        let Some(row) = rows.ok().and_then(|rows| rows.into_iter().next()) else {
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let (Ok(tag_id), Ok(mailbox_id), Ok(total), Ok(mut uid_validity), Ok(mut next_uid)) = (
            row.try_get::<_, i64>(0),
            row.try_get::<_, i64>(1),
            row.try_get::<_, i64>(2),
            row.try_get::<_, i64>(4),
            row.try_get::<_, i64>(5),
        ) else {
            self.selected.clear();
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let membership: bool = row.try_get(6).unwrap_or(false);
        let highest_modseq: i64 = row.try_get::<_, i64>(7).unwrap_or(1).max(1);
        // Bind/refresh the session's MailboxPrincipal to the selected mailbox so
        // subsequent mailbox-scoped commands (FETCH/SEARCH/STORE/APPEND/EXPUNGE)
        // enforce RLS against the selected (possibly secondary) owned mailbox.
        let needs_rebind = self
            .principal
            .as_ref()
            .is_none_or(|p| p.mailbox().get() != mailbox_id);
        if needs_rebind {
            let (Ok(actor), Ok(mb)) = (ActorId::new(self.user_id), MailboxId::new(mailbox_id))
            else {
                self.selected.clear();
                self.reply(tag, "NO No such mailbox");
                return;
            };
            let Ok(selected_principal) = tx_factory
                .mint_capability_mailbox(actor, mb, &self.user_email, &self.client_ip)
                .await
            else {
                self.selected.clear();
                self.reply(tag, "NO No such mailbox");
                return;
            };
            if selected_principal.require_read().is_err() {
                self.selected.clear();
                self.reply(tag, "NO No such mailbox");
                return;
            }
            self.principal = Some(selected_principal);
        }
        self.selected = folder;
        self.mailbox_id = mailbox_id;
        self.tag_id = tag_id;
        self.use_membership_uid = membership;
        self.selected_highest_modseq = Some(highest_modseq);
        if req.condstore {
            self.condstore_enabled = true;
        }
        if uid_validity == 0 {
            uid_validity = fallback_uid_validity();
        }
        if next_uid < 1 {
            if let Some(max) = self.max_uid_fallback().await {
                if max > 0 {
                    next_uid = max;
                }
            }
        }
        self.emit_select_headers(total, uid_validity, next_uid, highest_modseq);
        if self.read_only {
            self.reply(tag, "OK [READ-ONLY] EXAMINE completed");
        } else {
            self.reply(tag, "OK [READ-WRITE] SELECT completed");
        }
    }

    /// Execute `SELECT`/`EXAMINE (... QRESYNC ...)` inside ONE `REPEATABLE READ READ ONLY`
    /// transaction so mailbox metadata (`UIDVALIDITY`, `UIDNEXT`, `HIGHESTMODSEQ`),
    /// live messages, and `imap_vanished_uids_since` share a single MVCC snapshot.
    async fn select_with_qresync(&mut self, tag: &str, folder: String, qr: QResyncParams) {
        let (Some(tx_factory), Some(user_principal)) =
            (self.tx_factory().cloned(), self.user_principal().cloned())
        else {
            self.selected.clear();
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let id_rows = tx_factory
            .run_user_read_pipelined(
                &user_principal,
                "SELECT t.id, t.mailbox_id \
                 FROM tags t JOIN mailboxes m ON m.id = t.mailbox_id \
                 WHERE m.user_id = $1 AND (t.name = $2 OR NULLIF(t.imap_name, '') = $2) \
                   AND t.imap_expose = TRUE LIMIT 1",
                &[(&self.user_id, Type::INT8), (&folder, Type::TEXT)],
            )
            .await;
        let Some(id_row) = id_rows.ok().and_then(|rows| rows.into_iter().next()) else {
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let (Ok(tag_id), Ok(mailbox_id)) =
            (id_row.try_get::<_, i64>(0), id_row.try_get::<_, i64>(1))
        else {
            self.reply(tag, "NO Server error");
            return;
        };
        let (Ok(actor), Ok(mb)) = (ActorId::new(self.user_id), MailboxId::new(mailbox_id)) else {
            self.reply(tag, "NO Server error");
            return;
        };
        let selected_principal = if let Some(p) = self
            .principal
            .as_ref()
            .filter(|p| p.mailbox().get() == mailbox_id)
        {
            p.clone()
        } else {
            let Ok(minted) = tx_factory
                .mint_capability_mailbox(actor, mb, &self.user_email, &self.client_ip)
                .await
            else {
                self.selected.clear();
                self.reply(tag, "NO No such mailbox");
                return;
            };
            minted
        };
        let Ok(read_cap) = selected_principal.require_read() else {
            self.selected.clear();
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let user_id = self.user_id;
        let last_modseq = qr.last_modseq;
        let req_validity = qr.uid_validity;
        let known_ref = qr.known_uids.clone();

        let Ok(mut tx) = tx_factory.begin_mailbox_read_repeatable(&read_cap).await else {
            self.reply(tag, "NO Server error");
            return;
        };
        let snap_res: Result<QResyncSelectSnapshot, StatementFailure> = async {
            crate::messages::require_live_folder(&mut tx, tag_id).await?;
            let meta_rows = tx
                .query(
                    "SELECT COALESCE(t.total_count, 0)::bigint, \
                     COALESCE(t.imap_uid_validity, 0)::bigint, \
                     COALESCE(t.imap_uid_next, 1)::bigint, \
                     COALESCE((imap_membership_uid_readiness(t.id)->>'ready')::boolean,FALSE), \
                     (COALESCE(m.jmap_email_state, 0) + 1)::bigint, \
                     GREATEST( \
                       COALESCE((SELECT MAX(t2.imap_uid_next) FROM tags t2 WHERE t2.mailbox_id = m.id), 1) - 1, \
                       COALESCE((SELECT MAX(m2.imap_uid) FROM messages m2 WHERE m2.mailbox_id = m.id), 0), \
                       COALESCE((SELECT MAX(j.imap_uid) FROM jmap_changes_journal j WHERE j.mailbox_id = m.id AND j.datatype = 'email'), 0) \
                     )::bigint \
                     FROM tags t JOIN mailboxes m ON m.id = t.mailbox_id \
                     WHERE t.id = $1 AND m.id = $2 AND m.user_id = $3 \
                       AND t.imap_expose = TRUE LIMIT 1",
                    &[
                        (&tag_id, Type::INT8),
                        (&mailbox_id, Type::INT8),
                        (&user_id, Type::INT8),
                    ],
                )
                .await?;
            let Some(meta) = meta_rows.first() else {
                return Err(crate::messages::failure("mailbox disappeared"));
            };
            let bad = |_| crate::messages::failure("metadata scan failed");
            let total = meta.try_get(0).map_err(bad)?;
            let mut uid_validity: i64 = meta.try_get(1).map_err(bad)?;
            let mut next_uid: i64 = meta.try_get(2).map_err(bad)?;
            let use_membership_uid: bool = meta.try_get(3).map_err(bad)?;
            let highest_modseq = meta.try_get::<_, i64>(4).map_err(bad)?.max(1);
            let mailbox_max_uid = meta.try_get::<_, i64>(5).map_err(bad)?.max(0);
            let uid_col = if use_membership_uid {
                "mt.imap_uid"
            } else {
                "m.imap_uid"
            };
            if next_uid < 1 {
                let fb_sql = format!(
                    "SELECT COALESCE(MAX({uid_col}), 0) + 1 FROM messages m \
                     JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
                     WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE"
                );
                let fb = tx
                    .query(&fb_sql, &[(&tag_id, Type::INT8), (&mailbox_id, Type::INT8)])
                    .await?;
                let max = fb.first().and_then(|r| r.try_get::<_, i64>(0).ok())
                    .ok_or_else(|| crate::messages::failure("invalid fallback UID"))?;
                if max > 0 {
                    next_uid = max;
                }
            }
            if uid_validity == 0 {
                uid_validity = fallback_uid_validity();
            }

            let delta = if req_validity == uid_validity {
                let legacy_bound = if use_membership_uid { 0 } else { mailbox_max_uid };
                let star_uid = next_uid.saturating_sub(1).max(legacy_bound);
                let (vanished, resync_required) = query_vanished_uids_in_tx(
                    &mut tx,
                    mailbox_id,
                    tag_id,
                    last_modseq,
                    use_membership_uid,
                    known_ref.as_deref(),
                    star_uid,
                )
                .await?;
                let rows = crate::messages::read_fetch_rows_in_tx(
                    &mut tx,
                    tag_id,
                    use_membership_uid,
                    known_ref.as_deref(),
                    true,
                    (!resync_required).then_some(last_modseq),
                )
                .await?;
                let aligned_floor = if let Some((seqs, uids)) = &qr.seq_match {
                    // Sequence anchors need not belong to the known UIDs or
                    // have changed since the cursor. Use original positions.
                    let anchors = crate::messages::read_fetch_rows_in_tx(
                        &mut tx,
                        tag_id,
                        use_membership_uid,
                        Some(seqs),
                        false,
                        None,
                    )
                    .await?;
                    crate::messages::compute_qresync_aligned_uid_floor(seqs, uids, &anchors)
                } else {
                    0
                };
                Some(QResyncDelta {
                    rows,
                    vanished,
                    resync_required,
                    aligned_floor,
                })
            } else {
                None
            };

            Ok(QResyncSelectSnapshot {
                total,
                uid_validity,
                next_uid,
                mailbox_max_uid,
                use_membership_uid,
                highest_modseq,
                delta,
            })
        }
        .await;
        let (Ok(snap), Ok(())) = (snap_res, tx.finish().await) else {
            self.reply(tag, "NO Server error");
            return;
        };

        self.principal = Some(selected_principal);
        self.selected = folder;
        self.mailbox_id = mailbox_id;
        self.tag_id = tag_id;
        self.use_membership_uid = snap.use_membership_uid;
        self.selected_highest_modseq = Some(snap.highest_modseq);
        self.condstore_enabled = true;

        self.emit_select_headers(
            snap.total,
            snap.uid_validity,
            snap.next_uid,
            snap.highest_modseq,
        );

        if let Some(delta) = snap.delta {
            let max_active_uid = delta.rows.iter().map(|r| r.msg.uid).max().unwrap_or(0);
            let legacy_bound = if snap.use_membership_uid {
                0
            } else {
                snap.mailbox_max_uid
            };
            let star_uid = max_active_uid
                .max(snap.next_uid.saturating_sub(1))
                .max(legacy_bound);
            let aligned_floor = delta.aligned_floor;
            let vanished_str = if delta.resync_required {
                let mut fallback_ranges = if let Some(known) = qr.known_uids.as_deref() {
                    crate::messages::subtract_live_from_ranges(known, &delta.rows, star_uid)
                } else if star_uid >= 1 {
                    crate::messages::subtract_live_from_ranges(
                        &[Range {
                            lo: 1,
                            hi: star_uid,
                        }],
                        &delta.rows,
                        star_uid,
                    )
                } else {
                    Vec::new()
                };
                if aligned_floor > 0 {
                    fallback_ranges = fallback_ranges
                        .into_iter()
                        .filter_map(|(lo, hi)| {
                            (hi > aligned_floor)
                                .then_some((lo.max(aligned_floor.saturating_add(1)), hi))
                        })
                        .collect();
                }
                crate::messages::format_uid_ranges(&fallback_ranges)
            } else {
                let bounded: Vec<i64> = delta
                    .vanished
                    .iter()
                    .copied()
                    .filter(|&uid| uid > aligned_floor)
                    .collect();
                crate::messages::format_uid_set(&bounded)
            };
            if !vanished_str.is_empty() {
                self.reply("*", &format!("VANISHED (EARLIER) {vanished_str}"));
            }
            for row in &delta.rows {
                let flags = crate::messages::flag_names_joined(&row.msg);
                self.reply(
                    "*",
                    &format!(
                        "{} FETCH (UID {} FLAGS ({}) MODSEQ ({}))",
                        row.msg.seq, row.msg.uid, flags, row.msg.modseq
                    ),
                );
            }
        }

        if self.read_only {
            self.reply(tag, "OK [READ-ONLY] EXAMINE completed");
        } else {
            self.reply(tag, "OK [READ-WRITE] SELECT completed");
        }
    }

    fn emit_select_headers(
        &mut self,
        total: i64,
        uid_validity: i64,
        next_uid: i64,
        highest_modseq: i64,
    ) {
        self.reply("*", "FLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen)");
        self.reply("*", &format!("{total} EXISTS"));
        self.reply("*", &format!("OK [UIDVALIDITY {uid_validity}] UIDs valid"));
        self.reply("*", &format!("OK [UIDNEXT {next_uid}] Predicted next UID"));
        self.reply(
            "*",
            "OK [PERMANENTFLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen)] Flags permitted",
        );
        if self.condstore_enabled {
            self.reply("*", &format!("OK [HIGHESTMODSEQ {highest_modseq}] Highest"));
        }
    }

    /// MAX(uid)+1 under the mailbox scope, only when the tag has no stored next UID.
    async fn max_uid_fallback(&self) -> Option<i64> {
        let tx_factory = self.tx_factory()?;
        let read_cap = self.read_cap()?;
        let sql = if self.use_membership_uid {
            "SELECT COALESCE(MAX(mt.imap_uid), 0) + 1 FROM messages m \
             JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
             WHERE mt.tag_id = $1 AND mt.is_primary = TRUE"
        } else {
            "SELECT COALESCE(MAX(m.imap_uid), 0) + 1 FROM messages m \
             JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
             WHERE mt.tag_id = $1 AND mt.is_primary = TRUE"
        };
        let rows = tx_factory
            .run_mailbox_read_pipelined(&read_cap, sql, &[(&self.tag_id, Type::INT8)])
            .await
            .ok()?;
        rows.first()?.try_get::<_, i64>(0).ok()
    }
}

fn fallback_uid_validity() -> i64 {
    // Non-security jitter on the microsecond clock.
    let micros = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0);
    let jitter = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() % 1_000_000)
        .unwrap_or(0);
    micros + i64::from(jitter)
}

const VANISHED_SQL: &str = "\
    SELECT CASE WHEN octet_length(value) <= 4194304 THEN value END \
    FROM (WITH delta AS MATERIALIZED ( \
      SELECT imap_vanished_uids_since($1,$2,$3,$4,$5)::text AS value \
    ) SELECT value FROM delta) AS journal";

/// Fail-closed query to `imap_vanished_uids_since` inside an existing snapshot
/// transaction (`MailboxTx<ReadOnly>`). Any DB error or malformed JSON returns `Err`.
pub(crate) async fn query_vanished_uids_in_tx(
    tx: &mut MailboxTx<ReadOnly>,
    mailbox_id: i64,
    tag_id: i64,
    since_modseq: i64,
    use_membership_uid: bool,
    known_ranges: Option<&[Range]>,
    star_uid: i64,
) -> Result<(Vec<i64>, bool), StatementFailure> {
    // Push small explicit UID sets into the journal reducer. Never expand
    // arbitrary spans such as 1:4294967295. Bound the payload before transfer.
    let known = known_ranges.and_then(|ranges| {
        let mut ids = Vec::new();
        for range in ranges {
            let lo = range.lo.min(range.hi);
            let hi = range.lo.max(range.hi);
            if lo <= 0 || hi - lo >= 4096 - ids.len() as i64 {
                return None;
            }
            ids.extend(lo..=hi);
        }
        Some(ids)
    });
    let rows = tx
        .query(
            VANISHED_SQL,
            &[
                (&mailbox_id, Type::INT8),
                (&tag_id, Type::INT8),
                (&since_modseq, Type::INT8),
                (&use_membership_uid, Type::BOOL),
                (&known, Type::INT8_ARRAY),
            ],
        )
        .await?;
    let text = rows
        .first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .ok_or_else(|| crate::messages::failure("imap_vanished_uids_since returned no payload"))?;
    let payload: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| crate::messages::failure("invalid imap_vanished_uids_since JSON"))?;
    let resync_required = payload
        .get("resyncRequired")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| crate::messages::failure("missing resyncRequired in vanished payload"))?;
    let mut vanished: Vec<i64> = payload
        .get("vanished")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| crate::messages::failure("missing vanished array in vanished payload"))?
        .iter()
        .map(|value| value.as_i64().filter(|uid| *uid > 0))
        .collect::<Option<_>>()
        .ok_or_else(|| crate::messages::failure("invalid UID in vanished payload"))?;
    if let Some(ranges) = known_ranges {
        let max_uid = vanished.iter().copied().max().unwrap_or(0).max(star_uid);
        if ranges.len() == 1 {
            vanished.retain(|uid| crate::messages::uid_in_ranges(*uid, ranges, max_uid));
        } else {
            let contains = crate::messages::range_membership(ranges, max_uid);
            vanished.retain(|uid| contains(*uid));
        }
    }
    Ok((vanished, resync_required))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QResyncParams {
    pub(crate) uid_validity: i64,
    pub(crate) last_modseq: i64,
    pub(crate) known_uids: Option<Vec<Range>>,
    pub(crate) seq_match: Option<(Vec<Range>, Vec<Range>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelectRequest {
    pub(crate) folder: String,
    pub(crate) condstore: bool,
    pub(crate) qresync: Option<QResyncParams>,
}

/// Find the starting index of a trailing `(CONDSTORE ...)` or `(QRESYNC ...)`
/// parameter block after the mailbox name, preserving legacy folder names verbatim.
fn find_select_params(args: &str) -> Option<usize> {
    let trimmed = args.trim_end();
    if !trimmed.ends_with(')') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut in_quotes = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && bytes[i] == b'(' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            let inner = trimmed[i + 1..trimmed.len() - 1].trim_start();
            let head = inner
                .split(|c: char| c.is_ascii_whitespace() || c == '(' || c == ')')
                .next()
                .unwrap_or("");
            if head.eq_ignore_ascii_case("CONDSTORE") || head.eq_ignore_ascii_case("QRESYNC") {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

pub(crate) fn parse_select_args(args: &str) -> Result<SelectRequest, &'static str> {
    fn folder_name(arg: &str) -> String {
        canonical_mailbox(
            arg.strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(arg),
        )
    }
    let Some(param_start) = find_select_params(args) else {
        return Ok(SelectRequest {
            folder: folder_name(args),
            condstore: false,
            qresync: None,
        });
    };
    let folder_raw = args[..param_start].trim();
    let folder = folder_name(folder_raw);
    let trimmed = args.trim_end();
    let inner = trimmed[param_start + 1..trimmed.len() - 1].trim();
    let mut condstore = false;
    let mut qresync = None;
    let mut rest = inner;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '(')
            .unwrap_or(rest.len());
        let kw = &rest[..end];
        rest = rest[end..].trim_start();
        if kw.eq_ignore_ascii_case("CONDSTORE") {
            condstore = true;
        } else if kw.eq_ignore_ascii_case("QRESYNC") {
            if qresync.is_some() || !rest.starts_with('(') {
                return Err("BAD Invalid QRESYNC parameters");
            }
            // Match balanced parens for the QRESYNC argument list.
            let mut depth = 0usize;
            let mut close_idx = None;
            for (idx, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            close_idx = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(close_idx) = close_idx else {
                return Err("BAD Invalid QRESYNC parameters");
            };
            let q_inner = rest[1..close_idx].trim();
            rest = &rest[close_idx + 1..];
            // Optional 4th seq-match-data: (<known-sequence-set> <known-uid-set>),
            // strictly ascending, no '*', and equal cardinality (RFC 7162 §3.2.5.2).
            let (q_head, seq_match_raw) = match q_inner.find('(') {
                Some(pos) => (q_inner[..pos].trim(), Some(q_inner[pos..].trim())),
                None => (q_inner, None),
            };
            let seq_match = if let Some(sm) = seq_match_raw {
                if !sm.starts_with('(') || !sm.ends_with(')') {
                    return Err("BAD Invalid QRESYNC seq-match-data");
                }
                let sm_inner = sm[1..sm.len() - 1].trim();
                if sm_inner.contains('(') || sm_inner.contains(')') {
                    return Err("BAD Invalid QRESYNC seq-match-data");
                }
                let sm_parts: Vec<&str> = sm_inner.split_whitespace().collect();
                if sm_parts.len() != 2 {
                    return Err("BAD Invalid QRESYNC seq-match-data");
                }
                let (Some((seq_ranges, seq_count)), Some((uid_ranges, uid_count))) = (
                    crate::messages::parse_strict_ascending_set_no_star(sm_parts[0]),
                    crate::messages::parse_strict_ascending_set_no_star(sm_parts[1]),
                ) else {
                    return Err("BAD Invalid QRESYNC seq-match-data");
                };
                if seq_count != uid_count {
                    return Err("BAD Invalid QRESYNC seq-match-data");
                }
                Some((seq_ranges, uid_ranges))
            } else {
                None
            };
            let tokens: Vec<&str> = q_head.split_whitespace().collect();
            if tokens.len() < 2 || tokens.len() > 3 {
                return Err("BAD Invalid QRESYNC parameters");
            }
            let Ok(uid_validity) = tokens[0].parse::<i64>() else {
                return Err("BAD Invalid QRESYNC UIDVALIDITY");
            };
            let Ok(last_modseq) = tokens[1].parse::<i64>() else {
                return Err("BAD Invalid QRESYNC MODSEQ");
            };
            // RFC 7162 §3.2.5.2: both uidvalidity and mod-sequence-value MUST be >= 1.
            if uid_validity <= 0 || last_modseq <= 0 {
                return Err("BAD Invalid QRESYNC parameters");
            }
            let known_uids = if let Some(uid_spec) = tokens.get(2) {
                let Some(parsed) = crate::messages::parse_uid_set_strict_no_star(uid_spec) else {
                    return Err("BAD Invalid QRESYNC known UID set");
                };
                Some(parsed)
            } else {
                None
            };
            condstore = true;
            qresync = Some(QResyncParams {
                uid_validity,
                last_modseq,
                known_uids,
                seq_match,
            });
        } else {
            return Err("BAD Unknown SELECT parameter");
        }
    }
    Ok(SelectRequest {
        folder,
        condstore,
        qresync,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthHooks, BearerIdentity, ConnectionMeta, ThreatAction, ThreatGate, ThreatPolicy,
        WebhookPolicy,
    };
    use base64::{engine::general_purpose::STANDARD, Engine};
    use futures_util::future::BoxFuture;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn vanished_query_passes_read_only_admission() {
        assert_eq!(setjoin_pg::statement::admit_select(VANISHED_SQL), Ok(()));
    }

    #[tokio::test]
    async fn blob_reader_is_scoped_to_one_live_server() {
        let server = || {
            Server::new(
                TxFactory::new(setjoin_pg::AppPool::from_dsn("", 1).unwrap()),
                ThreatPolicy::Unwired,
                WebhookPolicy::Unwired,
            )
        };
        let first = server().with_blob_reader(|_, _| Box::pin(async { Ok(vec![42]) }));
        let second = server();
        assert!(second.blob_reader.is_none());
        let reader = first.blob_reader.as_ref().unwrap();
        assert_eq!(reader("key".into(), 1).await.unwrap(), [42]);
    }

    #[derive(Default)]
    struct LockedGate {
        account_checks: AtomicUsize,
        ip_failures: AtomicUsize,
    }

    impl ThreatGate for LockedGate {
        fn intercept<'a>(
            &'a self,
            meta: &'a ConnectionMeta,
        ) -> BoxFuture<'a, (ThreatAction, Duration)> {
            assert!(meta.username.is_empty());
            let action = if self.ip_failures.load(Ordering::Relaxed) >= 2 {
                ThreatAction::Reject
            } else {
                ThreatAction::Allow
            };
            Box::pin(async move { (action, Duration::ZERO) })
        }

        fn check_account_lockout<'a>(
            &'a self,
            meta: &'a ConnectionMeta,
        ) -> BoxFuture<'a, (ThreatAction, Duration)> {
            Box::pin(async move {
                assert_eq!(meta.username, "locked@example.test");
                assert_eq!(meta.source_ip, "127.0.0.1");
                self.account_checks.fetch_add(1, Ordering::Relaxed);
                (ThreatAction::Reject, Duration::ZERO)
            })
        }

        fn record_ip_failure<'a>(&'a self, meta: &'a ConnectionMeta) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                assert!(meta.username.is_empty());
                assert_eq!(meta.source_ip, "127.0.0.1");
                self.ip_failures.fetch_add(1, Ordering::Relaxed);
            })
        }

        fn record_result<'a>(
            &'a self,
            _: &'a ConnectionMeta,
            _: bool,
            _: i64,
        ) -> BoxFuture<'a, ()> {
            panic!("a denied or unattributed attempt must not change account lockouts")
        }

        fn evaluate_post_auth<'a>(
            &'a self,
            _: &'a mut ConnectionMeta,
        ) -> BoxFuture<'a, (ThreatAction, String)> {
            panic!("denied credentials must not reach post-auth policy")
        }
    }

    struct Verifier;
    impl AuthHooks for Verifier {
        fn verify_bearer<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<BearerIdentity>> {
            Box::pin(async move {
                (token == "valid").then(|| BearerIdentity {
                    user_id: 1,
                    email: "locked@example.test".into(),
                })
            })
        }
    }

    async fn denied_oauthbearer_attempts(tokens: &[&str]) -> Arc<LockedGate> {
        let gate = Arc::new(LockedGate::default());
        // No host configured, so best-effort audit writes cannot reach a database.
        let pool = setjoin_pg::AppPool::from_dsn("", 1).unwrap();
        let server = Server::new(
            TxFactory::new(pool),
            ThreatPolicy::Enforced(gate.clone()),
            WebhookPolicy::Unwired,
        )
        .with_auth_hooks(Arc::new(Verifier));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, peer) = listener.accept().await.unwrap();
        let mut session = new_session(Arc::new(server), Io::Plain(socket), Some(peer));
        session.secure = true; // Exercise the SASL exchange after the TLS boundary.
        for token in tokens {
            let frame = STANDARD.encode(format!("n,,\x01auth=Bearer {token}\x01\x01"));
            let args = format!("OAUTHBEARER {frame}");
            client.write_all(b"AQ==\r\n").await.unwrap();
            assert!(timeout(
                Duration::from_secs(5),
                auth::authenticate(&mut session, "a", &args)
            )
            .await
            .unwrap());
            assert!(!session.authed);
            assert_eq!(
                session.out,
                b"a NO [AUTHENTICATIONFAILED] Authentication failed\r\n"
            );
            session.out.clear();
        }
        gate
    }

    #[tokio::test]
    async fn omitted_authzid_cannot_bypass_or_clear_account_lockout() {
        let gate = denied_oauthbearer_attempts(&["valid", "valid"]).await;
        assert_eq!(gate.account_checks.load(Ordering::Relaxed), 2);
        assert_eq!(gate.ip_failures.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn invalid_tokens_without_authzid_escalate_ip_lockout() {
        let gate = denied_oauthbearer_attempts(&["invalid", "invalid", "valid"]).await;
        assert_eq!(gate.ip_failures.load(Ordering::Relaxed), 2);
        assert_eq!(gate.account_checks.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn plaintext_never_advertises_or_accepts_bearer_even_without_a_certificate() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        struct Deny;
        impl AuthHooks for Deny {}
        // Lazy pool. A transport refusal must happen before any database use.
        let pool = setjoin_pg::AppPool::from_dsn("", 1).unwrap();
        let server = Server::new(
            TxFactory::new(pool),
            ThreatPolicy::Unwired,
            WebhookPolicy::Unwired,
        )
        .with_auth_hooks(Arc::new(Deny));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle(Arc::new(server), socket));
        let mut client = BufReader::new(stream);
        timeout(Duration::from_secs(5), async {
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("* OK [CAPABILITY "));
            assert!(!line.contains("AUTH="));
            for name in ["XOAUTH2", "OAUTHBEARER"] {
                let command = format!("x AUTHENTICATE {name}\r\n");
                client
                    .get_mut()
                    .write_all(command.as_bytes())
                    .await
                    .unwrap();
                line.clear();
                client.read_line(&mut line).await.unwrap();
                assert_eq!(line, "x NO [PRIVACYREQUIRED] Must issue STARTTLS first\r\n");
            }
            drop(client);
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn split_args_retains_quoted_arguments() {
        assert_eq!(split_args("user pass"), vec!["user", "pass"]);
        assert_eq!(
            split_args("\"a@b\" \"my secret password\""),
            vec!["\"a@b\"", "\"my secret password\""]
        );
        assert_eq!(split_args("  "), Vec::<&str>::new());
        assert_eq!(split_args("\"open"), vec!["\"open"]);
        assert_eq!(split_args("\"\"\"x\"\"\""), vec!["\"\"", "\"x\"", "\"\""]);
        assert_eq!(split_args("\u{e9}\"x y\""), vec!["\u{e9}\"x", "y\""]);
    }

    #[test]
    fn only_inbox_folds_case() {
        for name in ["INBOX", "Inbox", "iNbOx"] {
            assert_eq!(canonical_mailbox(name), "Inbox");
        }
        for name in ["Sent", "sent", "INBOX-Archive", ""] {
            assert_eq!(canonical_mailbox(name), name);
        }
    }

    #[test]
    fn parse_select_args_supports_condstore_and_qresync() {
        assert_eq!(
            parse_select_args("INBOX").unwrap(),
            SelectRequest {
                folder: "Inbox".into(),
                condstore: false,
                qresync: None,
            }
        );
        assert_eq!(
            parse_select_args("\"My Folder\" (CONDSTORE)").unwrap(),
            SelectRequest {
                folder: "My Folder".into(),
                condstore: true,
                qresync: None,
            }
        );
        let q = parse_select_args("INBOX (QRESYNC (1111 42 1:10,15 (1:3 2,5,9)))").unwrap();
        assert_eq!(q.folder, "Inbox");
        assert!(q.condstore);
        let qr = q.qresync.unwrap();
        assert_eq!(qr.uid_validity, 1111);
        assert_eq!(qr.last_modseq, 42);
        assert_eq!(
            qr.known_uids.unwrap(),
            vec![Range { lo: 1, hi: 10 }, Range { lo: 15, hi: 15 }]
        );
        assert_eq!(
            qr.seq_match.unwrap(),
            (
                vec![Range { lo: 1, hi: 3 }],
                vec![
                    Range { lo: 2, hi: 2 },
                    Range { lo: 5, hi: 5 },
                    Range { lo: 9, hi: 9 }
                ]
            )
        );

        // RFC 7162 BAD rejections
        assert!(parse_select_args("INBOX (QRESYNC (1111 0))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (0 5))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 1:*))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 1:5 (1:* 2:6)))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 1:5 (1:3)))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 1:5 (1:3 2:6) trailing))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 (3:1 1:3)))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 (2,1 1,2)))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 (1:2 10:12)))").is_err());
        assert!(parse_select_args("INBOX (QRESYNC (1111 5 (1,2,2 10,20,30)))").is_err());
    }
}
