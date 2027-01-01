//! Go's `IMAPConnector` (`mailserver/internal/migration/imap_client.go`): dial under
//! the SSRF private-address policy, `LOGIN`, `LIST "" "*"`, read-only `SELECT`
//! (`EXAMINE`) and bounded `UID FETCH (RFC822 FLAGS)` pages of 100 UIDs. The
//! protocol client is deliberately small: only the verbs and response shapes the
//! connector uses.
use super::{Batch, Change, Checkpoint, Dialer, ItemKind, MailFlags, SourceItem};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// `imapCommandDeadline`: one post-handshake command round trip.
pub const COMMAND_DEADLINE: Duration = Duration::from_secs(120);
/// `maxMigrationMessageBytes`.
pub const MAX_MESSAGE: usize = 64 << 20;
/// `sourceBatchSize`.
pub const BATCH: u32 = 100;

#[derive(Clone, Debug, Default)]
pub struct ImapConfig {
    pub host: String,
    pub port: i64,
    pub tls_mode: String,
    pub private_hosts: Vec<String>,
    pub private_cidrs: Vec<String>,
    pub username: String,
    pub password: String,
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Io for T {}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Atom(String),
    Quoted(String),
    Literal(Vec<u8>),
    Nil(String),
    List(Vec<Token>),
}

impl Token {
    fn text(&self) -> Option<String> {
        match self {
            Token::Atom(s) | Token::Quoted(s) => Some(s.clone()),
            Token::Literal(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }
}

fn fetch_flags(fields: &[Token]) -> MailFlags {
    // Only the last FLAGS list applies. Quoted strings and literals are not flag atoms.
    for field in fields.as_chunks::<2>().0.iter().rev() {
        let [Token::Atom(name), Token::List(values)] = field else {
            continue;
        };
        if !name.eq_ignore_ascii_case("FLAGS") {
            continue;
        }
        let mut flags = MailFlags::default();
        for value in values {
            let Token::Atom(flag) = value else { continue };
            if flag.eq_ignore_ascii_case(r"\Seen") {
                flags.is_read = true;
            } else if flag.eq_ignore_ascii_case(r"\Flagged") {
                flags.is_flagged = true;
            }
        }
        return flags;
    }
    MailFlags::default()
}

enum Seg {
    Text(Vec<u8>),
    Literal(Vec<u8>),
}

enum Response {
    Tagged { tag: String, ok: bool, text: String },
    Untagged(Vec<Seg>),
    Continuation,
}

struct Parser<'a> {
    segs: &'a [Seg],
    seg: usize,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        match self.segs.get(self.seg)? {
            Seg::Text(t) => t.get(self.pos).copied(),
            Seg::Literal(_) => None,
        }
    }
    fn bump(&mut self) {
        self.pos += 1;
    }
    fn at_literal(&self) -> bool {
        matches!(self.segs.get(self.seg), Some(Seg::Literal(_)))
    }
    fn skip_space(&mut self) {
        while self.peek() == Some(b' ') {
            self.bump();
        }
    }
    /// Move past a text segment that is exhausted (the next one is a literal).
    fn advance_seg(&mut self) {
        if let Some(Seg::Text(t)) = self.segs.get(self.seg) {
            if self.pos >= t.len() {
                self.seg += 1;
                self.pos = 0;
            }
        }
    }
    fn value(&mut self) -> Option<Token> {
        self.skip_space();
        self.advance_seg();
        if self.at_literal() {
            let Seg::Literal(b) = &self.segs[self.seg] else {
                return None;
            };
            let token = Token::Literal(b.clone());
            self.seg += 1;
            self.pos = 0;
            return Some(token);
        }
        match self.peek()? {
            b'(' => {
                self.bump();
                let mut items = vec![];
                loop {
                    self.skip_space();
                    self.advance_seg();
                    if self.peek() == Some(b')') {
                        self.bump();
                        return Some(Token::List(items));
                    }
                    if self.peek().is_none() && !self.at_literal() {
                        return None;
                    }
                    items.push(self.value()?);
                }
            }
            b'"' => {
                self.bump();
                let mut out = Vec::new();
                loop {
                    match self.peek()? {
                        b'\\' => {
                            self.bump();
                            out.push(self.peek()?);
                            self.bump();
                        }
                        b'"' => {
                            self.bump();
                            break;
                        }
                        c => {
                            out.push(c);
                            self.bump();
                        }
                    }
                }
                Some(Token::Quoted(String::from_utf8_lossy(&out).into_owned()))
            }
            _ => {
                let mut out = Vec::new();
                // `BODY[HEADER]` style atoms contain brackets and may hold spaces
                // inside the brackets only in `BODY[HEADER.FIELDS (..)]`; the
                // connector never requests those.
                while let Some(c) = self.peek() {
                    if matches!(c, b' ' | b'(' | b')') {
                        break;
                    }
                    out.push(c);
                    self.bump();
                }
                let s = String::from_utf8_lossy(&out).into_owned();
                if s.eq_ignore_ascii_case("NIL") {
                    Some(Token::Nil(s))
                } else {
                    Some(Token::Atom(s))
                }
            }
        }
    }
}

/// Placeholder while the plain stream is handed to the TLS handshake.
struct Closed;
impl AsyncRead for Closed {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Closed {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Go's wording for the dial errors a test can provoke.
pub fn dial_error(error: &std::io::Error) -> String {
    io_error(std::io::Error::new(error.kind(), error.to_string()))
}

fn io_error(error: std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match error.kind() {
        ConnectionRefused => "connect: connection refused".into(),
        UnexpectedEof => "EOF".into(),
        TimedOut => "i/o timeout".into(),
        ConnectionReset => "read: connection reset by peer".into(),
        BrokenPipe => "write: broken pipe".into(),
        _ => error.to_string(),
    }
}

/// One IMAP connection: tag counter and a read buffer.
pub struct Conn {
    io: Box<dyn Io>,
    buf: Vec<u8>,
    tag: u32,
}

impl Conn {
    fn new(io: Box<dyn Io>) -> Self {
        Conn {
            io,
            buf: Vec::new(),
            tag: 0,
        }
    }

    async fn fill(&mut self) -> Result<(), String> {
        let mut chunk = [0u8; 16384];
        let n = self.io.read(&mut chunk).await.map_err(io_error)?;
        if n == 0 {
            return Err("EOF".into());
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    async fn line(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if let Some(at) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line = self.buf[..at].to_vec();
                self.buf.drain(..at + 2);
                return Ok(line);
            }
            self.fill().await?;
        }
    }

    async fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        while self.buf.len() < n {
            self.fill().await?;
        }
        Ok(self.buf.drain(..n).collect())
    }

    async fn response(&mut self) -> Result<Response, String> {
        let first = self.line().await?;
        if first.first() == Some(&b'+') {
            return Ok(Response::Continuation);
        }
        if first.first() != Some(&b'*') {
            // Tagged: `<tag> OK|NO|BAD [CODE] text`.
            let text = String::from_utf8_lossy(&first).into_owned();
            let mut parts = text.splitn(3, ' ');
            let tag = parts.next().unwrap_or("").to_owned();
            let status = parts.next().unwrap_or("").to_ascii_uppercase();
            let rest = parts.next().unwrap_or("");
            // go-imap's `StatusResp.Info` excludes the response code.
            let info = if let Some(stripped) = rest.strip_prefix('[') {
                stripped
                    .split_once(']')
                    .map(|(_, t)| t.trim_start())
                    .unwrap_or("")
            } else {
                rest
            };
            return Ok(Response::Tagged {
                tag,
                ok: status == "OK",
                text: info.to_owned(),
            });
        }
        let mut segs = vec![];
        let mut line = first[1..].to_vec();
        loop {
            // A trailing `{N}` (or `{N+}`) announces a literal of N bytes.
            let literal = (line.last() == Some(&b'}'))
                .then(|| line.iter().rposition(|&c| c == b'{'))
                .flatten()
                .and_then(|open| {
                    let digits = &line[open + 1..line.len() - 1];
                    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
                    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                        return None;
                    }
                    let n = std::str::from_utf8(digits).ok()?.parse::<usize>();
                    Some((open, n.unwrap_or(usize::MAX)))
                });
            match literal {
                Some((_, n)) if n > MAX_MESSAGE => {
                    // An unread literal leaves the stream out of frame.
                    self.io = Box::new(Closed);
                    self.buf.clear();
                    return Err(format!(
                        "RFC822 message exceeds the {} MiB migration cap",
                        MAX_MESSAGE >> 20
                    ));
                }
                Some((open, n)) => {
                    line.truncate(open);
                    segs.push(Seg::Text(line));
                    let data = self.bytes(n).await?;
                    segs.push(Seg::Literal(data));
                    line = self.line().await?;
                }
                None => {
                    segs.push(Seg::Text(line));
                    return Ok(Response::Untagged(segs));
                }
            }
        }
    }

    /// Send one command and collect its untagged responses.
    async fn command(&mut self, text: &str) -> Result<Vec<Vec<Seg>>, String> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        self.io
            .write_all(format!("{tag} {text}\r\n").as_bytes())
            .await
            .map_err(io_error)?;
        self.io.flush().await.map_err(io_error)?;
        let mut out = vec![];
        loop {
            match self.response().await? {
                Response::Untagged(segs) => out.push(segs),
                Response::Continuation => {}
                Response::Tagged {
                    tag: t, ok, text, ..
                } if t == tag => {
                    return if ok { Ok(out) } else { Err(text) };
                }
                Response::Tagged { .. } => {}
            }
        }
    }
}

/// A quoted string, or a synchronising literal when the text needs one.
fn argument(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Modified UTF-7 (RFC 3501 section 5.1.3), both directions.
pub fn utf7_decode(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let mut b64 = String::new();
        let mut closed = false;
        for d in chars.by_ref() {
            if d == '-' {
                closed = true;
                break;
            }
            b64.push(d);
        }
        if !closed {
            out.push('&');
            out.push_str(&b64);
            continue;
        }
        if b64.is_empty() {
            out.push('&');
            continue;
        }
        let std: String = b64.replace(',', "/");
        let pad = (4 - std.len() % 4) % 4;
        let padded = format!("{std}{}", "=".repeat(pad));
        use base64::{engine::general_purpose::STANDARD, Engine};
        match STANDARD.decode(padded.as_bytes()) {
            Ok(bytes) => {
                let units: Vec<u16> = bytes
                    .chunks(2)
                    .filter(|p| p.len() == 2)
                    .map(|p| u16::from_be_bytes([p[0], p[1]]))
                    .collect();
                out.push_str(&String::from_utf16_lossy(&units));
            }
            Err(_) => {
                out.push('&');
                out.push_str(&b64);
                out.push('-');
            }
        }
    }
    out
}

pub fn utf7_encode(s: &str) -> String {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
    let mut out = String::new();
    let mut pending: Vec<u16> = vec![];
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&STANDARD_NO_PAD.encode(bytes).replace('/', ","));
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if ('\u{20}'..='\u{7e}').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut units = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut units));
        }
    }
    flush(&mut pending, &mut out);
    out
}

pub struct Folder {
    pub name: String,
    pub path: Vec<String>,
    pub tags: Vec<String>,
}

/// `folderPath`.
pub fn folder_path(name: &str, delimiter: &str) -> Vec<String> {
    let delim = if delimiter.is_empty() { "/" } else { delimiter };
    name.split(delim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `folderTags`: special-use attributes, well-known names, the i18n table, then the leaf.
pub fn folder_tags(name: &str, delimiter: &str, attrs: &[String]) -> Vec<String> {
    for a in attrs {
        let tag = match a.to_lowercase().as_str() {
            "\\sent" => "Sent",
            "\\drafts" => "Drafts",
            "\\trash" => "Trash",
            "\\junk" | "\\spam" => "Spam",
            "\\archive" => "Archive",
            _ => continue,
        };
        return vec![tag.into()];
    }
    let lower = name.to_lowercase();
    let ends = |s: &[&str]| s.iter().any(|x| lower.ends_with(x));
    let tag = if lower == "inbox" {
        Some("Inbox")
    } else if lower == "sent" || ends(&[".sent", "/sent"]) {
        Some("Sent")
    } else if lower == "drafts" || ends(&[".drafts", "/drafts"]) {
        Some("Drafts")
    } else if lower == "trash" || lower == "deleted items" || ends(&[".trash", "/trash"]) {
        Some("Trash")
    } else if lower == "junk"
        || lower == "spam"
        || lower == "junk e-mail"
        || ends(&[".junk", "/spam"])
    {
        Some("Spam")
    } else if lower == "archive" || ends(&[".archive", "/archive"]) {
        Some("Archive")
    } else {
        None
    };
    if let Some(tag) = tag {
        return vec![tag.into()];
    }
    if let Some((_, tag)) = super::folder_i18n::NAMES.iter().find(|(n, _)| *n == name) {
        return vec![(*tag).into()];
    }
    let delim = if delimiter.is_empty() { "/" } else { delimiter };
    let parts: Vec<&str> = name.split(delim).collect();
    let mut leaf = parts[parts.len() - 1];
    if leaf.is_empty() && parts.len() > 1 {
        leaf = parts[parts.len() - 2];
    }
    if leaf.is_empty() {
        vec![]
    } else {
        vec![leaf.into()]
    }
}

/// Keep persisted source selector digests stable. Expansion would create a
/// second identity for a previously imported mailbox.
fn selector_host(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut l = c.to_lowercase();
            match (l.next(), l.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        })
        .collect()
}

fn fetch_uid(token: &Token) -> Option<u32> {
    let Token::Atom(value) = token else {
        return None;
    };
    nz_number(value)
}

fn nz_number(value: &str) -> Option<u32> {
    if value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub struct ImapConnector {
    pub config: ImapConfig,
    dialer: Dialer,
    /// Last closed UID range and its namespace, kept together per folder.
    resume: BTreeMap<String, FolderStatus>,
    session: Option<Session>,
}

struct Session {
    conn: Conn,
    folders: Vec<Folder>,
    folder: usize,
    status: Option<FolderStatus>,
    next_uid: u32,
}

#[derive(Clone, Copy)]
struct FolderStatus {
    uid_validity: u32,
    high_water: u32,
}

fn resync_required(folder: &str, reason: &str) -> String {
    format!(
        "IMAP folder {}: {reason}, controlled resynchronization required",
        go_quote(folder)
    )
}

/// Only an untagged OK response code can supply mailbox metadata. Bracketed
/// text elsewhere in a response is not evidence of a UID namespace.
fn uid_code(responses: &[Vec<Seg>], key: &str) -> Result<Option<u32>, String> {
    let mut found = None;
    for response in responses {
        let Some(Seg::Text(line)) = response.first() else {
            continue;
        };
        let line = String::from_utf8_lossy(line);
        let Some((status, text)) = line.trim_start().split_once(' ') else {
            continue;
        };
        if !status.eq_ignore_ascii_case("OK") {
            continue;
        }
        let Some(code) = text.trim_start().strip_prefix('[') else {
            continue;
        };
        let name = code.split([' ', ']']).next().unwrap_or_default();
        if !name.eq_ignore_ascii_case(key) {
            continue;
        }
        let value = code[name.len()..]
            .split_once(']')
            .and_then(|(value, _)| value.strip_prefix(' '))
            .and_then(nz_number)
            .ok_or_else(|| format!("invalid {key}"))?;
        if found.is_some_and(|previous| previous != value) {
            return Err(format!("conflicting {key}"));
        }
        found = Some(value);
    }
    Ok(found)
}

impl FolderStatus {
    fn check_namespace(
        responses: &[Vec<Seg>],
        saved: Option<&Self>,
    ) -> Result<Option<u32>, String> {
        // Object IDs include UIDVALIDITY. Restarting at UID 1 would create
        // another projection even if the replacement folder is identical.
        let reported = uid_code(responses, "UIDVALIDITY")?;
        if let (Some(current), Some(previous)) = (reported, saved) {
            if current != previous.uid_validity {
                return Err("UIDVALIDITY changed".into());
            }
        }
        Ok(reported)
    }

    fn examine(responses: &[Vec<Seg>], saved: Option<&Self>) -> Result<(Self, u32), String> {
        let uid_validity = Self::check_namespace(responses, saved)?.ok_or("missing UIDVALIDITY")?;
        let next = uid_code(responses, "UIDNEXT")?.ok_or("missing UIDNEXT")?;
        let last = saved.map_or(0, |s| s.high_water);
        if last >= next {
            return Err("UIDNEXT regressed behind the checkpoint".into());
        }
        Ok((
            Self {
                uid_validity,
                high_water: next - 1,
            },
            last + 1,
        ))
    }
}

impl ImapConnector {
    pub fn new(config: ImapConfig, dialer: Dialer) -> Self {
        ImapConnector {
            config,
            dialer,
            resume: BTreeMap::new(),
            session: None,
        }
    }

    /// Durable checkpoints take precedence. A bare legacy UID cannot identify
    /// the namespace that owns the already imported messages.
    pub fn restore(
        &mut self,
        legacy: &BTreeMap<String, i64>,
        durable: &[(String, String, serde_json::Value)],
    ) -> Result<(), String> {
        let mut resume = BTreeMap::new();
        for (scope, kind, value) in durable {
            if kind != "imap_uid" {
                return Err(format!(
                    "restore source checkpoint {}: kind {} is not {}",
                    go_quote(scope),
                    go_quote(kind),
                    go_quote("imap_uid")
                ));
            }
            let number = |key: &str| u32::try_from(value.get(key)?.as_u64()?).ok();
            if let (Some(uid), Some(old)) = (value.get("uid"), value.get("lastUID")) {
                if uid != old {
                    return Err(resync_required(scope, "conflicting checkpoint UIDs"));
                }
            }
            let high_water = number("uid")
                .or_else(|| number("lastUID"))
                .ok_or_else(|| resync_required(scope, "invalid checkpoint UID"))?;
            let uid_validity = number("uidValidity")
                .filter(|n| *n != 0)
                .ok_or_else(|| resync_required(scope, "invalid checkpoint UIDVALIDITY"))?;
            let saved = FolderStatus {
                uid_validity,
                high_water,
            };
            if resume.insert(scope.clone(), saved).is_some() {
                return Err(resync_required(scope, "duplicate checkpoint"));
            }
        }
        for (scope, uid) in legacy {
            if *uid != 0 && !resume.contains_key(scope) {
                return Err(resync_required(scope, "legacy UID lacks UIDVALIDITY"));
            }
        }
        self.resume = resume;
        self.session = None;
        Ok(())
    }

    /// `ResolveSourceIdentity`: (mailbox key, selector digest).
    pub fn identity(&self) -> Result<(String, String), String> {
        use sha2::{Digest, Sha256};
        let selector = format!(
            "{}\0{}",
            go_trim(&selector_host(&self.config.host)),
            go_trim(&self.config.username)
        );
        if selector.trim_matches('\0').is_empty() {
            return Err("IMAP source mailbox selector is required".into());
        }
        let digest = hex(&Sha256::digest(format!("imap\0{selector}").as_bytes()));
        Ok((format!("imap:{digest}"), digest))
    }

    async fn dial(&self) -> Result<Conn, String> {
        let port = u16::try_from(self.config.port)
            .map_err(|_| format!("dial tcp: address {}: invalid port", self.config.port))?;
        let stream = self
            .dialer
            .dial(
                &self.config.host,
                port,
                &self.config.private_hosts,
                &self.config.private_cidrs,
            )
            .await
            .map_err(|e| format!("IMAP destination is not allowed: {e}"))?;
        let tls = |stream: Box<dyn Io>| async {
            let connector = tls_connector()?;
            let name =
                tokio_rustls::rustls::pki_types::ServerName::try_from(self.config.host.clone())
                    .map_err(|e| format!("IMAP TLS handshake: {e}"))?;
            connector
                .connect(name, stream)
                .await
                .map_err(|e| format!("IMAP TLS handshake: {e}"))
        };
        match self.config.tls_mode.as_str() {
            "tls" => {
                let secured = tls(stream).await?;
                let mut conn = Conn::new(Box::new(secured));
                greeting(&mut conn).await?;
                Ok(conn)
            }
            "starttls" => {
                let mut conn = Conn::new(stream);
                greeting(&mut conn).await?;
                timed(conn.command("STARTTLS"))
                    .await
                    .map_err(|e| format!("STARTTLS failed: {e}"))?;
                let plain = std::mem::replace(&mut conn.io, Box::new(Closed));
                let secured = tls(plain).await?;
                Ok(Conn::new(Box::new(secured)))
            }
            "none" => {
                let mut conn = Conn::new(stream);
                greeting(&mut conn).await?;
                Ok(conn)
            }
            other => Err(format!("unsupported IMAP TLS mode {}", go_quote(other))),
        }
    }

    async fn login(&self, conn: &mut Conn) -> Result<(), String> {
        timed(conn.command(&format!(
            "LOGIN {} {}",
            argument(&self.config.username),
            argument(&self.config.password)
        )))
        .await
        .map_err(|e| format!("imap login: {e}"))?;
        Ok(())
    }

    /// `TestConnection`: dial, log in, list the root.
    pub async fn test_connection(&self) -> Result<(), String> {
        let mut conn = self.dial().await?;
        self.login(&mut conn).await?;
        timed(conn.command("LIST \"\" \"*\""))
            .await
            .map_err(|e| format!("imap list: {e}"))?;
        let _ = timed(conn.command("LOGOUT")).await;
        Ok(())
    }

    /// Admin `test-connection` without credentials: reachability and TLS only.
    pub async fn reachability(&self) -> Result<(), String> {
        let mut conn = self.dial().await?;
        let _ = timed(conn.command("LOGOUT")).await;
        Ok(())
    }

    async fn list_folders(conn: &mut Conn) -> Result<Vec<Folder>, String> {
        let responses = timed(conn.command("LIST \"\" \"*\""))
            .await
            .map_err(|e| format!("imap list: {e}"))?;
        let mut folders = vec![];
        for segs in responses {
            let mut p = Parser {
                segs: &segs,
                seg: 0,
                pos: 0,
            };
            let Some(Token::Atom(kind)) = p.value() else {
                continue;
            };
            if !kind.eq_ignore_ascii_case("LIST") {
                continue;
            }
            let (Some(Token::List(attrs)), Some(delim), Some(name)) =
                (p.value(), p.value(), p.value())
            else {
                return Err("invalid IMAP LIST response".into());
            };
            let attrs: Vec<String> = attrs.iter().filter_map(Token::text).collect();
            let delimiter = delim.text().unwrap_or_default();
            let name = match name {
                Token::Nil(name) => name,
                other => other.text().ok_or("invalid IMAP LIST mailbox")?,
            };
            let name = utf7_decode(&name);
            if attrs.iter().any(|a| a.eq_ignore_ascii_case("\\Noselect")) {
                continue;
            }
            folders.push(Folder {
                path: folder_path(&name, &delimiter),
                tags: folder_tags(&name, &delimiter, &attrs),
                name,
            });
        }
        Ok(folders)
    }

    /// The next closed page, or `None` when every folder is done. Each call reads
    /// at most one UID range of 100.
    pub async fn next_batch(&mut self) -> Result<Option<Batch>, String> {
        if self.session.is_none() {
            let mut conn = self.dial().await?;
            self.login(&mut conn).await?;
            let folders = Self::list_folders(&mut conn).await?;
            // A renamed or vanished folder leaves its old projections behind.
            // Check all saved scopes before accepting any new folder identities.
            if !self.resume.is_empty() {
                let listed: std::collections::BTreeSet<_> =
                    folders.iter().map(|folder| folder.name.as_str()).collect();
                for name in self.resume.keys() {
                    if !listed.contains(name.as_str()) {
                        return Err(resync_required(name, "saved folder missing from LIST"));
                    }
                }
            }
            self.session = Some(Session {
                conn,
                folders,
                folder: 0,
                status: None,
                next_uid: 0,
            });
        }
        loop {
            let session = self.session.as_mut().expect("session");
            if session.folder >= session.folders.len() {
                let _ = timed(session.conn.command("LOGOUT")).await;
                self.session = None;
                return Ok(None);
            }
            let name = session.folders[session.folder].name.clone();
            if session.status.is_none() {
                let responses = timed(
                    session
                        .conn
                        .command(&format!("EXAMINE {}", argument(&utf7_encode(&name)))),
                )
                .await
                .map_err(|e| format!("imap select {}: {e}", go_quote(&name)))?;
                let (status, start) = FolderStatus::examine(&responses, self.resume.get(&name))
                    .map_err(|reason| resync_required(&name, &reason))?;
                let session = self.session.as_mut().expect("session");
                if start > status.high_water {
                    session.folder += 1;
                    continue;
                }
                session.status = Some(status);
                session.next_uid = start;
            }
            let session = self.session.as_mut().expect("session");
            let status = session.status.expect("status");
            let range_start = session.next_uid;
            let range_end = range_start
                .checked_add(BATCH - 1)
                .filter(|e| *e <= status.high_water)
                .unwrap_or(status.high_water);
            let responses = timed(session.conn.command(&format!(
                "UID FETCH {range_start}:{range_end} (RFC822 FLAGS)"
            )))
            .await?;
            // An unsolicited namespace change invalidates the entire page.
            if let Err(reason) = FolderStatus::check_namespace(&responses, Some(&status)) {
                self.session = None;
                return Err(resync_required(&name, &reason));
            }
            let folder = &session.folders[session.folder];
            let mut items: Vec<SourceItem> = vec![];
            let mut oversize = None;
            for segs in &responses {
                let mut p = Parser {
                    segs,
                    seg: 0,
                    pos: 0,
                };
                let Some(Token::Atom(sequence)) = p.value() else {
                    continue;
                };
                if !matches!(sequence.bytes().next(), Some(b'0'..=b'9' | b'+' | b'-')) {
                    continue;
                }
                let Some(Token::Atom(kind)) = p.value() else {
                    continue;
                };
                if !kind.eq_ignore_ascii_case("FETCH") {
                    continue;
                }
                if nz_number(&sequence).is_none() {
                    return Err("invalid IMAP FETCH sequence".into());
                }
                let Some(Token::List(fields)) = p.value() else {
                    return Err("invalid IMAP FETCH list".into());
                };
                p.skip_space();
                p.advance_seg();
                if p.seg != segs.len() {
                    return Err("trailing IMAP FETCH data".into());
                }
                let (mut uid, mut raw) = (None, None);
                let mut it = fields.iter();
                while let Some(key) = it.next() {
                    let (Token::Atom(key), Some(value)) = (key, it.next()) else {
                        return Err("invalid IMAP FETCH field".into());
                    };
                    let upper = key.to_ascii_uppercase();
                    if upper == "UID" {
                        if uid.is_some() {
                            return Err("duplicate IMAP FETCH UID".into());
                        }
                        uid = Some(fetch_uid(value).ok_or("invalid IMAP FETCH UID")?);
                    } else if upper == "RFC822" || upper == "BODY[]" {
                        if raw.is_some() {
                            return Err("duplicate IMAP FETCH body".into());
                        }
                        raw = Some(match value {
                            Token::Literal(b) => b.clone(),
                            Token::Quoted(s) => s.clone().into_bytes(),
                            _ => return Err("invalid IMAP FETCH body".into()),
                        });
                    } else if upper.starts_with("BODY[")
                        || matches!(upper.as_str(), "RFC822.HEADER" | "RFC822.TEXT")
                    {
                        return Err("partial IMAP FETCH body".into());
                    }
                }
                // Unsolicited flag updates need not carry a message.
                let Some(raw) = raw else { continue };
                let uid = uid.ok_or("missing IMAP FETCH UID")?;
                if !(range_start..=range_end).contains(&uid) || items.iter().any(|i| i.uid == uid) {
                    return Err("unexpected IMAP FETCH UID".into());
                }
                if raw.len() > MAX_MESSAGE {
                    oversize.get_or_insert_with(|| {
                        format!(
                            "RFC822 message exceeds the {} MiB migration cap",
                            MAX_MESSAGE >> 20
                        )
                    });
                    continue;
                }
                items.push(SourceItem {
                    kind: ItemKind::Mail,
                    change: Change::Upsert,
                    object_id: format!("imap:{}:{}:{}", folder.name, status.uid_validity, uid),
                    version: hex(&<sha2::Sha256 as sha2::Digest>::digest(&raw)),
                    folder_id: folder.name.clone(),
                    raw,
                    ics: String::new(),
                    vcf: String::new(),
                    folder_path: folder.path.clone(),
                    tags: folder.tags.clone(),
                    flags: fetch_flags(&fields),
                    uid,
                    uid_validity: status.uid_validity,
                });
            }
            if let Some(error) = oversize {
                return Err(error);
            }
            items.sort_by_key(|i| i.uid);
            let batch = Batch {
                items,
                checkpoint: Checkpoint::Imap {
                    folder: folder.name.clone(),
                    uid: range_end,
                    uid_validity: status.uid_validity,
                },
            };
            if range_end == status.high_water {
                session.status = None;
                session.folder += 1;
            } else {
                session.next_uid = range_end + 1;
            }
            return Ok(Some(batch));
        }
    }
}

async fn greeting(conn: &mut Conn) -> Result<(), String> {
    let line = timed(conn.line()).await?;
    let status = line
        .strip_prefix(b"* ")
        .and_then(|rest| rest.split(|&b| b == b' ').next())
        .unwrap_or_default();
    if status.eq_ignore_ascii_case(b"OK") || status.eq_ignore_ascii_case(b"PREAUTH") {
        Ok(())
    } else {
        Err("unexpected greeting".into())
    }
}

async fn timed<T>(f: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
    match tokio::time::timeout(COMMAND_DEADLINE, f).await {
        Ok(r) => r,
        Err(_) => Err("i/o timeout".into()),
    }
}

fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    use tokio_rustls::rustls;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let config = rustls::ClientConfig::builder_with_provider(setjoin_tls::client_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("IMAP TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(std::sync::Arc::new(
        config,
    )))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn go_trim(s: &str) -> String {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{85}')
        .to_owned()
}

/// Go's `%q` for the strings these messages quote.
pub(crate) fn go_quote(s: &str) -> String {
    setjoin_mailboxes::private_policy::quote(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_requires_a_bound_uid_without_truncation() {
        use serde_json::json;

        let mut connector = ImapConnector::new(ImapConfig::default(), Dialer::system());
        let legacy = BTreeMap::from([("INBOX".to_owned(), 3)]);
        assert!(connector.restore(&legacy, &[]).is_err());
        for value in [
            json!({"uid": 3, "uidValidity": 0}),
            json!({"uid": 3, "uidValidity": 4_294_967_297_u64}),
            json!({"uid": 4_294_967_296_u64, "uidValidity": 1}),
            json!({"uid": 3, "lastUID": 2, "uidValidity": 1}),
        ] {
            let saved = [("INBOX".into(), "imap_uid".into(), value)];
            assert!(connector.restore(&legacy, &saved).is_err());
        }
    }

    #[test]
    fn examine_requires_unambiguous_uid_codes_and_monotonic_uidnext() {
        let saved = FolderStatus {
            uid_validity: 7,
            high_water: 3,
        };
        let line = |text: &str| vec![Seg::Text(text.as_bytes().to_vec())];
        for code in [
            "OK status [UIDVALIDITY 7]",
            "NO [UIDVALIDITY 7]",
            "OK [UIDVALIDITY 0]",
            "OK [UIDVALIDITY 07]",
            "OK [UIDVALIDITY 4294967296]",
            "OK [UIDVALIDITY 7",
        ] {
            let responses = [line(code), line("OK [UIDNEXT 4]")];
            assert!(FolderStatus::examine(&responses, None).is_err(), "{code}");
        }
        let mut responses = [line("ok [UidValidity 7]"), line("OK [UIDNEXT 4]")];
        let (status, start) = FolderStatus::examine(&responses, Some(&saved)).unwrap();
        assert_eq!((status.high_water, start), (3, 4));
        let exhausted = FolderStatus {
            high_water: u32::MAX,
            ..saved
        };
        assert!(FolderStatus::examine(&responses, Some(&exhausted)).is_err());
        responses[1] = line("OK [UIDNEXT 04]");
        assert!(FolderStatus::examine(&responses, Some(&saved)).is_err());
        responses[1] = line("OK [UIDNEXT 3]");
        assert!(FolderStatus::examine(&responses, Some(&saved)).is_err());
        responses[1] = line("OK [UIDVALIDITY 8]");
        assert!(FolderStatus::check_namespace(&responses, None).is_err());
    }

    #[tokio::test]
    async fn incomplete_list_cannot_publish_a_partial_folder_inventory() {
        for row in [r#"* LIST () "/""#, r#"* LIST () "/" ()"#] {
            let (client, mut peer) = tokio::io::duplex(1024);
            let mut conn = Conn::new(Box::new(client));
            let reply = format!("* LIST () \"/\" INBOX\r\n{row}\r\na1 OK listed\r\n");
            peer.write_all(reply.as_bytes()).await.unwrap();
            peer.shutdown().await.unwrap();
            let result = ImapConnector::list_folders(&mut conn).await;
            assert!(
                matches!(result, Err(e) if e.starts_with("invalid IMAP LIST")),
                "{row}"
            );
        }
    }

    #[tokio::test]
    async fn list_preserves_nil_as_a_mailbox_name() -> Result<(), String> {
        let (client, mut peer) = tokio::io::duplex(1024);
        let mut conn = Conn::new(Box::new(client));
        peer.write_all(b"* LIST () NIL nIl\r\na1 OK listed\r\n")
            .await
            .unwrap();
        peer.shutdown().await.unwrap();
        let folders = ImapConnector::list_folders(&mut conn).await?;
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].name, "nIl");
        Ok(())
    }

    #[tokio::test]
    async fn namespace_change_during_examine_or_fetch_never_yields_a_checkpoint() {
        for (validity, next) in [(8, 1), (8, 4), (8, 9), (7, 9)] {
            let mut connector = ImapConnector::new(ImapConfig::default(), Dialer::system());
            let value = serde_json::json!({"lastUID": 3, "uidValidity": 7});
            connector
                .restore(
                    &BTreeMap::new(),
                    &[("INBOX".into(), "imap_uid".into(), value)],
                )
                .unwrap();
            let (client, mut peer) = tokio::io::duplex(1024);
            connector.session = Some(Session {
                conn: Conn::new(Box::new(client)),
                folders: vec![Folder {
                    name: "INBOX".into(),
                    path: vec![],
                    tags: vec![],
                }],
                folder: 0,
                status: None,
                next_uid: 0,
            });
            let mut reply = format!(
                "* OK [UIDVALIDITY {validity}]\r\n* OK [UIDNEXT {next}]\r\na1 OK examined\r\n"
            );
            let mut expected = String::from("a1 EXAMINE \"INBOX\"\r\n");
            if validity == 7 {
                expected.push_str("a2 UID FETCH 4:8 (RFC822 FLAGS)\r\n");
                reply.push_str("* OK [UIDVALIDITY 8]\r\na2 OK fetched\r\n");
            }
            peer.write_all(reply.as_bytes()).await.unwrap();
            peer.shutdown().await.unwrap();
            let Err(error) = connector.next_batch().await else {
                panic!("accepted a changed UID namespace")
            };
            assert!(error.contains("UIDVALIDITY changed"));
            assert!(error.contains("controlled resynchronization required"));
            drop(connector);
            let mut commands = String::new();
            peer.read_to_string(&mut commands).await.unwrap();
            assert_eq!(commands, expected);
        }
    }

    #[tokio::test]
    async fn greeting_requires_a_positive_status() -> Result<(), String> {
        for (line, accepted) in [
            ("* ok ready", true),
            ("* PREAUTH ready", true),
            ("* BYE unavailable", false),
            ("* 1 EXISTS", false),
            ("* OKAY ready", false),
            ("a1 OK ready", false),
        ] {
            let (client, mut peer) = tokio::io::duplex(1024);
            let mut conn = Conn::new(Box::new(client));
            peer.write_all(format!("{line}\r\n").as_bytes())
                .await
                .map_err(io_error)?;
            assert_eq!(greeting(&mut conn).await.is_ok(), accepted, "{line}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn oversized_literal_is_rejected_before_reading_the_payload() -> Result<(), String> {
        for size in [(MAX_MESSAGE + 1).to_string(), "18446744073709551616".into()] {
            let (client, mut peer) = tokio::io::duplex(1024);
            let mut conn = Conn::new(Box::new(client));
            let header = format!("* 1 FETCH (UID 1 RFC822 {{{size}}}\r\n");
            peer.write_all(header.as_bytes()).await.map_err(io_error)?;
            peer.shutdown().await.map_err(io_error)?;
            assert!(matches!(
                conn.response().await,
                Err(error) if error == "RFC822 message exceeds the 64 MiB migration cap"
            ));
            assert!(matches!(
                conn.command("NOOP").await,
                Err(error) if error == "write: broken pipe"
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_fetch_never_advances_the_uid_range() {
        let invalid_fields = [
            r#"UID 4294967297 RFC822 "bad""#,
            r#"UID -4294967295 RFC822 "bad""#,
            r#"UID 0 RFC822 "bad""#,
            r#"UID 01 RFC822 "bad""#,
            r#"UID "1" RFC822 "bad""#,
            r#"UID 1 UID 2 RFC822 "bad""#,
            r#"UID 2 RFC822 "duplicate""#,
            r#"UID 3 RFC822 "outside""#,
            r#"RFC822 "missing UID""#,
            r#"UID 1 BODY[HEADER] "partial""#,
            r#"UID 1 RFC822.TEXT "partial""#,
            r#"UID 1 RFC822 "first" BODY[] "second""#,
            r#"UID 1 RFC822 "bad" FLAGS (\Seen"#,
            r#"UID 1 RFC822 "bad") (UID 2"#,
            "UID 1 RFC822 NIL",
        ];
        let invalid_sequences =
            ["0", "01", "4294967296", "-1", "+1", "1a"].map(|n| (n, r#"UID 1 RFC822 "bad""#));
        for (sequence, fields) in invalid_fields
            .into_iter()
            .map(|fields| ("1", fields))
            .chain(invalid_sequences)
        {
            let mut connector = ImapConnector::new(ImapConfig::default(), Dialer::system());
            let (client, mut peer) = tokio::io::duplex(1024);
            connector.session = Some(Session {
                conn: Conn::new(Box::new(client)),
                folders: vec![Folder {
                    name: "INBOX".into(),
                    path: vec![],
                    tags: vec![],
                }],
                folder: 0,
                status: Some(FolderStatus {
                    uid_validity: 7,
                    high_water: 2,
                }),
                next_uid: 1,
            });
            let reply = format!(
                "* 2 FETCH (UID 2 RFC822 \"two\")\r\n* {sequence} FETCH ({fields})\r\na1 OK fetched\r\n\
                 * OK FETCH in progress\r\n* 1 FETCH (FLAGS (\\Seen))\r\n\
                 * 1 FETCH (BODY[] {{3}}\r\none UID 1)\r\n\
                 * 2 FETCH (UID 2 RFC822 \"two\")\r\na2 OK fetched\r\n"
            );
            peer.write_all(reply.as_bytes()).await.unwrap();
            peer.shutdown().await.unwrap();
            assert!(connector.next_batch().await.is_err(), "{sequence} {fields}");
            let batch = connector.next_batch().await.unwrap().unwrap();
            assert_eq!(batch.items.len(), 2);
            assert_eq!(batch.items[0].object_id, "imap:INBOX:7:1");
            assert_eq!(batch.items[0].raw.as_slice(), b"one");
            assert_eq!(batch.items[1].uid, 2);
            assert!(matches!(
                batch.checkpoint,
                Checkpoint::Imap {
                    uid: 2,
                    uid_validity: 7,
                    ..
                }
            ));
            drop(connector);
            let mut commands = String::new();
            peer.read_to_string(&mut commands).await.unwrap();
            assert_eq!(
                commands,
                "a1 UID FETCH 1:2 (RFC822 FLAGS)\r\na2 UID FETCH 1:2 (RFC822 FLAGS)\r\n"
            );
        }
    }

    #[test]
    fn utf7_round_trips() {
        for s in ["INBOX", "Sent Items", "收件箱", "a&b", "Entwürfe/Ä"] {
            assert_eq!(utf7_decode(&utf7_encode(s)), s);
        }
        assert_eq!(utf7_encode("a&b"), "a&-b");
        assert_eq!(utf7_decode("&AOQ-"), "ä");
    }

    #[test]
    fn tags_follow_go() {
        let tags = |n: &str, d: &str, a: &[&str]| {
            folder_tags(n, d, &a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(tags("INBOX", "/", &[]), ["Inbox"]);
        assert_eq!(tags("Whatever", "/", &["\\Sent"]), ["Sent"]);
        assert_eq!(tags("Foo.Trash", ".", &[]), ["Trash"]);
        assert_eq!(tags("收件箱", "/", &[]), ["Inbox"]);
        assert_eq!(tags("Work/Projects", "/", &[]), ["Projects"]);
        assert_eq!(folder_path("Work/Projects", "/"), ["Work", "Projects"]);
    }

    #[test]
    fn parser_reads_fetch_with_literal() {
        let segs = vec![
            Seg::Text(b"3 FETCH (UID 12 FLAGS (\\Seen \\Flagged) RFC822 ".to_vec()),
            Seg::Literal(b"Subject: x\r\n\r\nhi".to_vec()),
            Seg::Text(b")".to_vec()),
        ];
        let mut p = Parser {
            segs: &segs,
            seg: 0,
            pos: 0,
        };
        assert_eq!(p.value(), Some(Token::Atom("3".into())));
        assert_eq!(p.value(), Some(Token::Atom("FETCH".into())));
        let Some(Token::List(items)) = p.value() else {
            panic!("list")
        };
        assert_eq!(items.len(), 6);
        assert_eq!(items[5], Token::Literal(b"Subject: x\r\n\r\nhi".to_vec()));
        let flags = fetch_flags(&items);
        assert!(flags.is_read && flags.is_flagged);
    }

    #[test]
    fn fetch_flags_only_count_exact_system_atoms_in_a_flags_list() {
        for (fields, expected) in [
            (r"(UID 12)", (false, false)),
            (r"(FLAGS ())", (false, false)),
            (r"(FLAGS NIL)", (false, false)),
            (r"(FLAGS \Seen)", (false, false)),
            (r"(fLaGs (\SEEN \seen \Draft))", (true, false)),
            (r"(FLAGS (\fLAGged \Deleted))", (false, true)),
            (r"(FLAGS (\Seen) FLAGS (\Flagged))", (false, true)),
            (r"(OTHER (\Seen \Flagged))", (false, false)),
            (r#"("FLAGS" (\Seen \Flagged))"#, (false, false)),
            (r#"(FLAGS ("\\Seen" "\\Flagged"))"#, (false, false)),
            (r"(FLAGS ((\Seen \Flagged) NIL))", (false, false)),
            (
                r"(FLAGS (Seen Flagged \SeenLater \FlaggedExtra))",
                (false, false),
            ),
        ] {
            let mut p = Parser {
                segs: &[Seg::Text(fields.as_bytes().to_vec())],
                seg: 0,
                pos: 0,
            };
            let Some(Token::List(items)) = p.value() else {
                panic!("expected a FETCH list for {fields}")
            };
            let flags = fetch_flags(&items);
            assert_eq!((flags.is_read, flags.is_flagged), expected, "{fields}");
        }
    }

    #[test]
    fn fetch_flags_ignore_literals_in_keys_values_and_message_bytes() {
        let items = [
            Token::Literal(b"FLAGS".to_vec()),
            Token::List(vec![Token::Atom(r"\Seen".into())]),
            Token::Atom("FLAGS".into()),
            Token::List(vec![Token::Literal(br"\Flagged".to_vec())]),
            Token::Atom("RFC822".into()),
            Token::Literal(br"Subject: FLAGS (\Seen \Flagged)".to_vec()),
        ];
        for field in items.as_chunks::<2>().0 {
            let flags = fetch_flags(field);
            assert!(!flags.is_read && !flags.is_flagged, "{field:?}");
        }
    }

    #[test]
    fn tls_connector_builds_with_explicit_provider() {
        assert!(tls_connector().is_ok());
    }
}
