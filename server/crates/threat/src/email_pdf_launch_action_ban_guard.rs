//! Offline preflight for one complete transfer-decoded PDF attachment.
//! Serialize trusted observations and scans on one guard per immutable part.
//! Callers own durable stops, replay protection and floors across restarts,
//! and must separately extract and scan any permitted embedded files.
//!
//! As in the other PDF guards, require a single classic xref table, direct
//! stream lengths and bounded nesting. Reject all object streams. Inspect
//! names in every object and the trailer, never interpret stream payloads as
//! PDF syntax. No URL is fetched and success grants no release authority.
#![forbid(unsafe_code)]

pub use crate::pdf_js_action_guard::{MAX_BYTES, MAX_DEPTH, MAX_OBJECTS, MAX_STREAMS};
use crate::qr_phish_redirect_guard as targets;
use reqwest::Url;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;
pub const MAX_TOKENS: usize = 1 << 20;
pub const GO_TO: u8 = 1;
pub const HTTPS_URI: u8 = 2;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: Generation,
    /// Server-computed SHA-256 of the complete decoded attachment.
    pub sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.generation == other.generation
            && self.digest() == other.digest()
    }
}

/// Declaration order defines permanent stop precedence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

/// Inclusive limits. Charge each PDF value (including each container and
/// indirect reference) and each dictionary key once. The object and stream
/// budgets bound framing and xref records independently of the token count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_objects: usize,
    pub max_streams: usize,
    pub max_depth: usize,
    pub max_tokens: usize,
    /// Nonempty subset of GO_TO | HTTPS_URI. Static content needs no bit.
    pub allowed_actions: u8,
    pub allow_embedded_files: bool,
}

impl Limits {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_OBJECTS).contains(&self.max_objects)
            || !(1..=MAX_STREAMS).contains(&self.max_streams)
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_TOKENS).contains(&self.max_tokens)
            || self.allowed_actions == 0
            || self.allowed_actions & !(GO_TO | HTTPS_URI) != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_bytes: self.max_bytes.min(live.max_bytes),
            max_objects: self.max_objects.min(live.max_objects),
            max_streams: self.max_streams.min(live.max_streams),
            max_depth: self.max_depth.min(live.max_depth),
            max_tokens: self.max_tokens.min(live.max_tokens),
            allowed_actions: self.allowed_actions & live.allowed_actions,
            allow_embedded_files: self.allow_embedded_files && live.allow_embedded_files,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub limits: Limits,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub terminal: Option<Terminal>,
    pub quarantined: bool,
    /// Known stops are authoritative even if policy lookup failed.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued scan identifier and its immutable exclusive expiry.
    pub scan_id: i64,
    pub expires_at: i64,
    pub pdf: &'a [u8],
}

/// Fixed internal reasons only. Never forward input or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    ByteLimit,
    ObjectLimit,
    StreamLimit,
    TokenLimit,
    DepthLimit,
    InvalidHeader,
    InvalidXref,
    Malformed,
    Unsupported,
    ActionDenied,
    EmbeddedFile,
    UnsafeTarget,
}

pub struct EmailPdfLaunchActionBanGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Limits,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

impl EmailPdfLaunchActionBanGuard {
    pub fn new(binding: Binding, floor: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor.validate()?,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    /// Clockless trusted lifecycle evidence. Only authorized inspections
    /// disclose reversible quarantine. Ok here never admits an attachment.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.terminal = self.terminal.max(live.terminal);
        // A reversible quarantine outranks revocation and disablement for
        // this observation only. Preserve both stops through its release.
        match self.terminal {
            Some(Terminal::Revoked | Terminal::Disabled) if live.quarantined => Ok(()),
            Some(reason) => Err(Denial::Stopped(reason)),
            None => Ok(()),
        }
    }

    /// Supply sealed principals from the same live admission and UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.binding.matches(request.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;

        let policy = live
            .policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.tighten(policy.limits)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }

        // Commit only a validated, nonempty intersection and a valid clock.
        // Even quarantine or a rejected scan must retain a valid tightening.
        self.held_floor = floor;
        self.last_now = Some(now);
        self.receipts.retain(|&(_, end)| now < end);
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if request.scan_id <= 0
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|&(id, _)| id == request.scan_id) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        if request.pdf.len() > floor.max_bytes {
            return Err(Denial::ByteLimit);
        }
        if CtOutput::new(Sha256::digest(request.pdf)) != self.binding.digest() {
            return Err(Denial::InvalidBinding);
        }
        screen(request.pdf, floor)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

// Security projection of admin-identity's private PERM_CLASSES, including
// shared permissions. The parity test guards against policy drift.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&["mail.security"]),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Tenant-only: scope, object reach and permission must come from one role.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// The sibling PDF guards unconditionally reject embedded files. This
// reader applies the same framing rules to the original bytes while
// charging the token budget and enforcing the mail action allowlist.
fn screen(pdf: &[u8], policy: Limits) -> Result<(), Denial> {
    let mut reader = Reader {
        rest: pdf,
        tokens_left: policy.max_tokens,
        allowed_actions: policy.allowed_actions,
        allow_embedded_files: policy.allow_embedded_files,
    };
    match reader.line() {
        Some(b"%PDF-2.0" | [b'%', b'P', b'D', b'F', b'-', b'1', b'.', b'0'..=b'7']) => {}
        _ => return Err(Denial::InvalidHeader),
    }
    // Accept the conventional binary marker only as the complete second
    // line. Ordinary comments remain subject to the ASCII profile.
    if reader.rest.starts_with(b"%\xe2\xe3\xcf\xd3") && reader.line() != Some(b"%\xe2\xe3\xcf\xd3")
    {
        return Err(Denial::InvalidHeader);
    }

    let mut objects = Vec::new();
    let mut streams_left = policy.max_streams;
    loop {
        reader.skip_space();
        let offset = pdf
            .len()
            .checked_sub(reader.rest.len())
            .ok_or(Denial::Malformed)?;
        if reader.rest.starts_with(b"xref") {
            return reader.xref(&mut objects, offset, policy.max_depth);
        }
        if reader.rest.is_empty() {
            return Err(Denial::InvalidXref);
        }
        if objects.len() >= policy.max_objects {
            return Err(Denial::ObjectLimit);
        }
        let id = decimal(reader.word()).ok_or(Denial::Malformed)?;
        let generation = decimal(reader.word()).ok_or(Denial::Malformed)?;
        if id == 0 || generation >= 65_535 || reader.word() != b"obj" {
            return Err(Denial::Malformed);
        }
        let value = reader.value(policy.max_depth, Key::Other)?;
        let is_stream = reader.consume_word(b"stream");
        if is_stream {
            streams_left = streams_left.checked_sub(1).ok_or(Denial::StreamLimit)?;
            let Value::Dictionary(fields) = &value else {
                return Err(Denial::Malformed);
            };
            reader.stream(fields.length.ok_or(Denial::Malformed)?)?;
        }
        if reader.word() != b"endobj" {
            return Err(Denial::Malformed);
        }
        objects.try_reserve(1).map_err(|_| Denial::Capacity)?;
        objects.push(Object {
            id,
            generation,
            offset,
            dictionary: !is_stream && matches!(value, Value::Dictionary(_)),
        });
    }
}

struct Object {
    id: usize,
    generation: usize,
    offset: usize,
    dictionary: bool,
}

#[derive(Default)]
struct Fields {
    length: Option<usize>,
    size: Option<usize>,
    root: Option<(usize, usize)>,
    has_prev: bool,
}

enum Value {
    Integer(usize),
    Reference(usize, usize),
    Dictionary(Fields),
    Name(Key),
    Https,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Length,
    Size,
    Root,
    Prev,
    S,
    Uri,
    GoTo,
    Other,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r' | b' ')
}

fn boundary(byte: u8) -> bool {
    whitespace(byte) || b"()<>[]{}/%".contains(&byte)
}

fn decimal(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0usize, |n, &byte| {
        let digit = byte.checked_sub(b'0').filter(|d| *d < 10)?;
        n.checked_mul(10)?.checked_add(usize::from(digit))
    })
}

fn hex(byte: u8) -> Result<u8, Denial> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
        .ok_or(Denial::Malformed)
}

// Copies of the cursor allow bounded lookahead for indirect references.
#[derive(Clone, Copy)]
struct Reader<'a> {
    rest: &'a [u8],
    tokens_left: usize,
    allowed_actions: u8,
    allow_embedded_files: bool,
}

impl<'a> Reader<'a> {
    fn charge(&mut self) -> Result<(), Denial> {
        self.tokens_left = self.tokens_left.checked_sub(1).ok_or(Denial::TokenLimit)?;
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, Denial> {
        self.rest
            .split_off_first()
            .copied()
            .ok_or(Denial::Malformed)
    }

    fn consume(&mut self, prefix: &[u8]) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            return true;
        }
        false
    }

    fn line(&mut self) -> Option<&'a [u8]> {
        let end = self.rest.iter().position(|b| matches!(b, b'\r' | b'\n'))?;
        let (line, rest) = self.rest.split_at_checked(end)?;
        self.rest = rest;
        self.consume(b"\r");
        self.consume(b"\n");
        Some(line)
    }

    fn skip_space(&mut self) {
        loop {
            while let Some((&byte, rest)) = self.rest.split_first() {
                if !whitespace(byte) {
                    break;
                }
                self.rest = rest;
            }
            if !self.rest.starts_with(b"%") {
                return;
            }
            if self.line().is_none_or(|line| {
                line.iter()
                    .any(|&b| b != b'\t' && !(b' '..=b'~').contains(&b))
            }) {
                self.rest = &[];
                return;
            }
        }
    }

    fn raw_word(&mut self) -> &'a [u8] {
        match self.rest.iter().position(|&b| boundary(b)) {
            Some(end) => self.rest.split_off(..end).unwrap_or_default(),
            None => std::mem::take(&mut self.rest),
        }
    }

    fn word(&mut self) -> &'a [u8] {
        self.skip_space();
        self.raw_word()
    }

    fn consume_word(&mut self, keyword: &[u8]) -> bool {
        let mut trial = *self;
        if trial.word() != keyword {
            return false;
        }
        *self = trial;
        true
    }

    // PDF names are case-sensitive byte strings. Split at *raw* delimiters
    // and decode exactly once. A decoded delimiter stays inside the name.
    fn name(&mut self) -> Result<Key, Denial> {
        if !self.consume(b"/") {
            return Err(Denial::Malformed);
        }
        let mut raw = self.raw_word().iter().copied();
        let mut decoded = [0u8; 127];
        let capacity = decoded.len();
        let mut slots = decoded.iter_mut();
        while let Some(byte) = raw.next() {
            let byte = if byte == b'#' {
                let high = hex(raw.next().ok_or(Denial::Malformed)?)?;
                let low = hex(raw.next().ok_or(Denial::Malformed)?)?;
                (high << 4) | low
            } else {
                byte
            };
            // Reject controls and invisible characters before classification.
            if !byte.is_ascii_graphic() {
                return Err(Denial::Malformed);
            }
            *slots.next().ok_or(Denial::Unsupported)? = byte;
        }
        let len = capacity.checked_sub(slots.len()).ok_or(Denial::Malformed)?;
        match decoded.get(..len).ok_or(Denial::Malformed)? {
            b"Launch" | b"JavaScript" | b"JS" | b"OpenAction" | b"AA" | b"SubmitForm"
            | b"ImportData" | b"RichMedia" | b"XFA" | b"GoToR" | b"GoToE" => {
                Err(Denial::ActionDenied)
            }
            b"EmbeddedFile" | b"EmbeddedFiles" | b"EF" if !self.allow_embedded_files => {
                Err(Denial::EmbeddedFile)
            }
            b"Encrypt" | b"ObjStm" | b"XRef" | b"XRefStm" => Err(Denial::Unsupported),
            b"URI" if self.allowed_actions & HTTPS_URI == 0 => Err(Denial::ActionDenied),
            b"GoTo" if self.allowed_actions & GO_TO == 0 => Err(Denial::ActionDenied),
            b"URI" => Ok(Key::Uri),
            b"GoTo" => Ok(Key::GoTo),
            b"S" => Ok(Key::S),
            b"" => Err(Denial::Malformed),
            b"Prev" => Ok(Key::Prev),
            b"Length" => Ok(Key::Length),
            b"Size" => Ok(Key::Size),
            b"Root" => Ok(Key::Root),
            _ => Ok(Key::Other),
        }
    }

    fn value(&mut self, depth: usize, key: Key) -> Result<Value, Denial> {
        self.charge()?;
        self.skip_space();
        match self.rest.first().copied() {
            Some(b'/') => match self.name()? {
                Key::Uri | Key::GoTo if key != Key::S => Err(Denial::ActionDenied),
                name => Ok(Value::Name(name)),
            },
            Some(b'<') if self.consume(b"<<") => {
                self.dictionary(depth.checked_sub(1).ok_or(Denial::DepthLimit)?)
            }
            Some(b'(' | b'<') => self.string(depth, key),
            Some(b'[') => {
                let inner = depth.checked_sub(1).ok_or(Denial::DepthLimit)?;
                self.byte()?;
                loop {
                    self.skip_space();
                    if self.consume(b"]") {
                        return Ok(Value::Other);
                    }
                    self.value(inner, Key::Other)?;
                }
            }
            _ => self.scalar(),
        }
    }

    // /S must be direct. A target may precede /S but another dictionary
    // cannot supply it, and duplicate security-sensitive keys fail closed.
    fn dictionary(&mut self, depth: usize) -> Result<Value, Denial> {
        let mut fields = Fields::default();
        let mut subtype = None;
        let mut uri = false;
        loop {
            self.skip_space();
            if self.consume(b">>") {
                break;
            }
            self.charge()?;
            let key = self.name()?;
            let value = self.value(depth, key)?;
            match (key, value) {
                (Key::S, Value::Name(action @ (Key::Uri | Key::GoTo))) if subtype.is_none() => {
                    subtype = Some(action);
                }
                (Key::S, _) => return Err(Denial::ActionDenied),
                (Key::Uri, Value::Https) if !uri => uri = true,
                (Key::Uri, _) => return Err(Denial::UnsafeTarget),
                (Key::Length, Value::Integer(n)) if fields.length.is_none() => {
                    fields.length = Some(n)
                }
                (Key::Size, Value::Integer(n)) if fields.size.is_none() => fields.size = Some(n),
                (Key::Root, Value::Reference(id, generation)) if fields.root.is_none() => {
                    fields.root = Some((id, generation));
                }
                (Key::Prev, _) => fields.has_prev = true,
                (Key::Other, _) => {}
                _ => return Err(Denial::Malformed),
            }
        }
        if (subtype == Some(Key::Uri)) != uri {
            return Err(Denial::UnsafeTarget);
        }
        Ok(Value::Dictionary(fields))
    }

    // Only destination candidates require storage. Decoding never feeds bytes
    // back into the PDF lexer. An odd final hex digit gets a zero low nibble.
    fn string(&mut self, depth: usize, key: Key) -> Result<Value, Denial> {
        let target = key == Key::Uri;
        let literal = !self.consume(b"<");
        let mut bytes = Vec::new();
        let mut emit = |byte| {
            // Other hex strings can carry arbitrary binary data (e.g. /ID).
            if (literal || target) && !(b' '..=b'~').contains(&byte) {
                return Err(Denial::Malformed);
            }
            if target {
                if bytes.len() >= targets::MAX_PAYLOAD_BYTES {
                    return Err(Denial::Unsupported);
                }
                bytes.try_reserve(1).map_err(|_| Denial::Capacity)?;
                bytes.push(byte);
            }
            Ok(())
        };
        if !literal {
            let mut high = None;
            loop {
                match self.byte()? {
                    b'>' => {
                        if let Some(n) = high {
                            emit(n)?;
                        }
                        break;
                    }
                    b if whitespace(b) => {}
                    b => {
                        let digit = hex(b)?;
                        if let Some(n) = high.take() {
                            emit(n | digit)?;
                        } else {
                            high = Some(digit << 4);
                        }
                    }
                }
            }
        } else {
            self.byte()?;
            let mut nesting = 1usize;
            if depth == 0 {
                return Err(Denial::DepthLimit);
            }
            loop {
                let byte = match self.byte()? {
                    b'(' => {
                        nesting = nesting.checked_add(1).ok_or(Denial::DepthLimit)?;
                        if nesting > depth {
                            return Err(Denial::DepthLimit);
                        }
                        b'('
                    }
                    b')' => {
                        nesting = nesting.checked_sub(1).ok_or(Denial::Malformed)?;
                        if nesting == 0 {
                            break;
                        }
                        b')'
                    }
                    b'\\' => self.escape()?,
                    b => b,
                };
                emit(byte)?;
            }
        }
        if target {
            require_https(&bytes)?;
            Ok(Value::Https)
        } else {
            Ok(Value::Other)
        }
    }

    fn escape(&mut self) -> Result<u8, Denial> {
        match self.byte()? {
            b @ (b'(' | b')' | b'\\') => Ok(b),
            b @ b'0'..=b'7' => {
                let mut value = b & 7;
                for _ in 0..2 {
                    if !matches!(self.rest.first(), Some(b'0'..=b'7')) {
                        break;
                    }
                    let digit = self.byte()? & 7;
                    value = value
                        .checked_mul(8)
                        .and_then(|v| v.checked_add(digit))
                        .ok_or(Denial::Malformed)?;
                }
                Ok(value)
            }
            // No controls, line continuations or unknown reader-specific escapes.
            _ => Err(Denial::Malformed),
        }
    }

    fn scalar(&mut self) -> Result<Value, Denial> {
        let token = self.raw_word();
        if matches!(token, b"true" | b"false" | b"null") {
            return Ok(Value::Other);
        }
        if let Some(n) = decimal(token) {
            let mut trial = *self;
            if let Some(generation) = decimal(trial.word()) {
                if trial.word() == b"R" {
                    if n == 0 || generation >= 65_535 {
                        return Err(Denial::Malformed);
                    }
                    *self = trial;
                    return Ok(Value::Reference(n, generation));
                }
            }
            return Ok(Value::Integer(n));
        }
        // Other PDF numbers can have a sign and one decimal point. They
        // cannot serve as lengths, offsets or reference components.
        let digits = match token {
            [b'+' | b'-', rest @ ..] => rest,
            _ => token,
        };
        let mut dot = false;
        for byte in digits {
            if *byte == b'.' && !dot {
                dot = true;
            } else if !byte.is_ascii_digit() {
                return Err(Denial::Malformed);
            }
        }
        if digits.is_empty() || digits == b"." || (!dot && decimal(digits).is_none()) {
            return Err(Denial::Malformed);
        }
        if token.starts_with(b"-") && digits.iter().all(|b| matches!(b, b'0' | b'.')) {
            return Err(Denial::Malformed);
        }
        Ok(Value::Other)
    }

    // Never search binary data for endstream. Require the declared boundary
    // and its closing keyword before resuming object parsing.
    fn stream(&mut self, length: usize) -> Result<(), Denial> {
        if !self.consume(b"\r\n") && !self.consume(b"\n") {
            return Err(Denial::Malformed);
        }
        self.rest = self.rest.get(length..).ok_or(Denial::Malformed)?;
        self.consume(b"\r");
        self.consume(b"\n");
        if self.raw_word() != b"endstream" {
            return Err(Denial::Malformed);
        }
        Ok(())
    }

    fn xref(&mut self, objects: &mut [Object], offset: usize, depth: usize) -> Result<(), Denial> {
        let size = objects.len().checked_add(1).ok_or(Denial::InvalidXref)?;
        if objects.is_empty() || self.line() != Some(b"xref") {
            return Err(Denial::InvalidXref);
        }
        let count = self
            .line()
            .and_then(|line| line.strip_prefix(b"0 "))
            .and_then(decimal);
        if count != Some(size) {
            return Err(Denial::InvalidXref);
        }

        // Charge rows against actual parsed objects, never an attacker-supplied
        // count. No offset may target bytes in a string, comment or stream.
        self.row(0, 65_535, b"f")?;
        objects.sort_unstable_by_key(|object| object.id);
        for (index, object) in objects.iter().enumerate() {
            if index.checked_add(1) != Some(object.id) {
                return Err(Denial::InvalidXref);
            }
            self.row(object.offset, object.generation, b"n")?;
        }
        if self.word() != b"trailer" {
            return Err(Denial::InvalidXref);
        }
        let Value::Dictionary(fields) = self.value(depth, Key::Other)? else {
            return Err(Denial::InvalidXref);
        };
        // /Prev is also a legitimate link between adjacent outline items.
        if fields.has_prev {
            return Err(Denial::Unsupported);
        }
        let (root, generation) = fields.root.ok_or(Denial::InvalidXref)?;
        let catalog = root.checked_sub(1).and_then(|i| objects.get(i));
        if fields.size != Some(size)
            || !catalog.is_some_and(|o| o.dictionary && o.generation == generation)
            || self.word() != b"startxref"
            || self.line() != Some(b"")
            || self.line().and_then(decimal) != Some(offset)
            || !self.consume(b"%%EOF")
            || !self.rest.iter().copied().all(whitespace)
        {
            return Err(Denial::InvalidXref);
        }
        Ok(())
    }

    fn row(&mut self, offset: usize, generation: usize, flag: &[u8]) -> Result<(), Denial> {
        let (row, rest) = self.rest.split_at_checked(20).ok_or(Denial::InvalidXref)?;
        let fields = row
            .strip_suffix(b" \n")
            .or_else(|| row.strip_suffix(b"\r\n"))
            .or_else(|| row.strip_suffix(b" \r"))
            .ok_or(Denial::InvalidXref)?;
        let mut parts = fields.split(|&byte| byte == b' ');
        if parts.next().filter(|n| n.len() == 10).and_then(decimal) != Some(offset)
            || parts.next().filter(|n| n.len() == 5).and_then(decimal) != Some(generation)
            || parts.next() != Some(flag)
            || parts.next().is_some()
        {
            return Err(Denial::InvalidXref);
        }
        self.rest = rest;
        Ok(())
    }
}

fn require_https(bytes: &[u8]) -> Result<(), Denial> {
    // Shared checks cover the original authority, escaped UTF-8, legacy
    // IPv4 forms and mapped addresses after IpAddr::to_canonical().
    targets::inspect_message(
        targets::DecodePolicy {
            max_qr_codes: 1,
            max_payload_bytes: targets::MAX_PAYLOAD_BYTES,
            max_decoded_bytes: targets::MAX_PAYLOAD_BYTES,
        },
        &[bytes],
    )
    .map_err(|reason| match reason {
        targets::Denial::AtCapacity => Denial::Capacity,
        _ => Denial::UnsafeTarget,
    })?;
    // reqwest re-exports url::Url. Its HTTPS parser uses url::Host::parse
    // semantics. Require a DNS name even for otherwise public IP literals.
    let raw = std::str::from_utf8(bytes).map_err(|_| Denial::UnsafeTarget)?;
    let url = Url::parse(raw).map_err(|_| Denial::UnsafeTarget)?;
    let domain = url.domain().ok_or(Denial::UnsafeTarget)?;
    if url.scheme() != "https" || domain.split('.').any(|label| label.starts_with("xn--")) {
        return Err(Denial::UnsafeTarget);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_objects: MAX_OBJECTS,
        max_streams: MAX_STREAMS,
        max_depth: MAX_DEPTH,
        max_tokens: MAX_TOKENS,
        allowed_actions: GO_TO | HTTPS_URI,
        allow_embedded_files: true,
    };
    const ROOT: &str = "<< /Type /Catalog >>";

    fn pdf(objects: &[&str]) -> String {
        let mut doc = String::from("%PDF-1.7\n");
        let mut rows = String::from("0000000000 65535 f \n");
        for (index, body) in objects.iter().enumerate() {
            rows.push_str(&format!("{:010} 00000 n \n", doc.len()));
            doc.push_str(&format!("{} 0 obj\n{body}\nendobj\n", index + 1));
        }
        let offset = doc.len();
        let size = objects.len() + 1;
        doc.push_str(&format!(
            "xref\n0 {size}\n{rows}trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{offset}\n%%EOF"
        ));
        doc
    }

    fn fixture(pdf: &[u8]) -> (EmailPdfLaunchActionBanGuard, Live, Request<'_>) {
        let binding = Binding {
            tenant_id: 7,
            message_id: 9,
            generation: Generation(1),
            sha256: Sha256::digest(pdf).into(),
        };
        let guard = EmailPdfLaunchActionBanGuard::new(binding, LIMITS).unwrap();
        let live = Live {
            binding,
            terminal: None,
            quarantined: false,
            policy: Some(Policy {
                tenant_id: 7,
                limits: LIMITS,
            }),
        };
        let request = Request {
            binding,
            scan_id: 1,
            expires_at: 100,
            pdf,
        };
        (guard, live, request)
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn inspect(objects: &[&str], limits: Limits) -> Result<(), Denial> {
        let doc = pdf(objects);
        let (mut guard, mut live, req) = fixture(doc.as_bytes());
        live.policy = Some(Policy {
            tenant_id: 7,
            limits,
        });
        guard.check(&live, req, 0, allow)
    }

    #[test]
    fn lexical_names_are_checked_in_every_object_and_in_the_trailer() {
        for name in [
            "Launch",
            "JavaScript",
            "JS",
            "OpenAction",
            "AA",
            "SubmitForm",
        ] {
            let escaped = name
                .bytes()
                .map(|b| format!("#{b:02X}"))
                .collect::<String>();
            for spelling in [name, &escaped] {
                for body in [
                    format!("<< /{spelling} null >>"),
                    format!("<< /S/{spelling} /F(https://example.com) >>"),
                    format!("[[ /{spelling} ]]"),
                ] {
                    assert_eq!(inspect(&[ROOT, &body], LIMITS), Err(Denial::ActionDenied));
                }
            }
        }
        let doc = pdf(&[ROOT]).replace("/Root", "/A#41 null /Root");
        assert_eq!(screen(doc.as_bytes(), LIMITS), Err(Denial::ActionDenied));
        assert_eq!(
            inspect(
                &[ROOT, "<< /Title (text /Launch) /JSuffix null % /JS\n>>"],
                LIMITS
            ),
            Ok(())
        );
    }

    #[test]
    fn direct_uri_only_in_its_own_dictionary() {
        for body in [
            "<< /S/URI /URI(HTTPS://links.example.com/a%20b) >>",
            r"<< /U#52I(\150ttps://example.com) /S/U#52I >>",
            "<< /S/URI /URI<68747470733A2F2F6578616D706C652E636F6D> >>",
        ] {
            assert_eq!(inspect(&[ROOT, body], LIMITS), Ok(()));
            assert_eq!(
                inspect(
                    &[ROOT, body],
                    Limits {
                        allowed_actions: GO_TO,
                        ..LIMITS
                    }
                ),
                Err(Denial::ActionDenied)
            );
        }
        let local = "<< /S/GoTo /D(page) >>";
        assert_eq!(inspect(&[ROOT, local], LIMITS), Ok(()));
        assert_eq!(
            inspect(
                &[ROOT, local],
                Limits {
                    allowed_actions: HTTPS_URI,
                    ..LIMITS
                }
            ),
            Err(Denial::ActionDenied)
        );
        for body in [
            "<< /S/URI >>",
            "<< /S/URI /URI 3 0 R >>",
            "<< /S/URI /URI(https://example.com) /U#52I(https://example.com) >>",
            "<< /S/URI /A << /S/URI /URI(https://example.com) >> >>",
            "<< /S/URI /URI<687474703A2F2F6578616D706C652E636F6D> >>",
            r"<< /S/URI /URI(\150ttp://example.com) >>",
            "<< /S/Named >>",
            "<< /S 3 0 R >>",
            "<< /S/GoTo /S/URI /URI(https://example.com) >>",
        ] {
            assert!(inspect(&[ROOT, body, "(https://example.com)"], LIMITS).is_err());
        }
    }

    #[test]
    fn targets_and_diagnostics_are_safe() {
        for target in [
            "http://example.com",
            "file:///a",
            "javascript:alert",
            "//example.com",
            "https:///example.com",
            "https://@example.com",
            "https://sender@example.com/private",
            "https://localhost",
            "https://host.internal",
            "https://127.1",
            "https://0x7f000001",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:1.1.1.1]",
            "https://2130706433",
            "https://example.com/%0C",
            "https://example.com/%C2%A0",
            "https://example.com/%E1%85%9F",
            "https://example.com/%E1%85%A0",
            "https://example.com/%E3%85%A4",
            "https://example.com/%EF%BE%A0",
            "https://example.com/%EF%B8%8F",
            "https://example.com/%F3%A0%84%80",
        ] {
            let body = format!("<< /S/URI /URI({target}) /Title(private) >>");
            assert_eq!(
                format!("{:?}", inspect(&[ROOT, &body], LIMITS)),
                "Err(UnsafeTarget)"
            );
        }
    }

    #[test]
    fn rejects_ambiguous_scalars_names_and_invisible_text() {
        for value in [
            "-0.0",
            "-.00",
            "-00",
            "/L#00aunch",
            "/L#0caunch",
            "/L#4",
            "/#zz",
            r"(\014)",
        ] {
            assert_eq!(inspect(&[ROOT, value], LIMITS), Err(Denial::Malformed));
        }
        assert_eq!(inspect(&[ROOT, "[-0.01 0.0]"], LIMITS), Ok(()));
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{3000}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for value in [
                format!("/A{c}A"),
                format!("(a{c}b)"),
                format!("% {c}\nnull"),
            ] {
                assert!(inspect(&[ROOT, &value], LIMITS).is_err());
            }
        }
    }

    #[test]
    fn binary_header_does_not_change_the_xref_origin() {
        let mut doc = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let first = doc.len();
        doc.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        let offset = doc.len();
        let table = format!(
            "xref\n0 2\n0000000000 65535 f \n{first:010} 00000 n \n\
             trailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{offset}\n%%EOF"
        );
        doc.extend_from_slice(table.as_bytes());
        let (mut guard, live, req) = fixture(&doc);
        assert_eq!(guard.check(&live, req, 0, allow), Ok(()));
    }

    #[test]
    fn stream_framing_and_nested_objects_fail_closed() {
        let stream = "<< /Length 3 >>\nstream\n/JS\nendstream";
        assert_eq!(inspect(&[ROOT, stream], LIMITS), Ok(()));
        assert_eq!(
            inspect(&[ROOT, stream, "/JS"], LIMITS),
            Err(Denial::ActionDenied)
        );
        for body in [
            "<< /Type /ObjStm /N 999999999 >>",
            "<< /Type /Obj#53tm >>",
            "<< /XRefStm 0 >>",
            "<< /Encrypt null >>",
            "<< /Length 99 >>\nstream\nx\nendstream",
            "<< /Length 3 /Length 5 >>\nstream\n/JS\nendstream",
        ] {
            assert!(inspect(&[ROOT, body], LIMITS).is_err());
        }
        assert_eq!(
            inspect(&[ROOT, &"[".repeat(10000)], LIMITS),
            Err(Denial::DepthLimit)
        );
        let doc = pdf(&[ROOT, stream]);
        for end in 0..doc.len() {
            assert!(screen(&doc.as_bytes()[..end], LIMITS).is_err());
        }
        for broken in [
            doc.replace("0000000009", "0000000010"),
            doc.replace("/Size 3", "/Size 4"),
            doc.replace("/Root", "/Prev 0 /Root"),
            format!("{doc}\n/Launch"),
        ] {
            assert!(screen(broken.as_bytes(), LIMITS).is_err());
        }
    }

    #[test]
    fn budgets_include_the_trailer_and_do_not_reset_in_nested_values() {
        let stream = "<< /Length 1 >>\nstream\nx\nendstream";
        let objects = [ROOT, stream, stream, "<< /K [(x)] >>"];
        // Root and streams cost three each, the array object four, the trailer five.
        let exact = Limits {
            max_bytes: pdf(&objects).len(),
            max_tokens: 18,
            max_depth: 3,
            max_objects: 4,
            max_streams: 2,
            ..LIMITS
        };
        assert_eq!(inspect(&objects, exact), Ok(()));
        for (limits, reason) in [
            (
                Limits {
                    max_bytes: exact.max_bytes - 1,
                    ..exact
                },
                Denial::ByteLimit,
            ),
            (
                Limits {
                    max_tokens: 17,
                    ..exact
                },
                Denial::TokenLimit,
            ),
            (
                Limits {
                    max_objects: 3,
                    ..exact
                },
                Denial::ObjectLimit,
            ),
            (
                Limits {
                    max_streams: 1,
                    ..exact
                },
                Denial::StreamLimit,
            ),
            (
                Limits {
                    max_depth: 2,
                    ..exact
                },
                Denial::DepthLimit,
            ),
        ] {
            assert_eq!(inspect(&objects, limits), Err(reason));
        }
    }

    #[test]
    fn binding_is_checked_before_observing_or_disclosing_any_stop() {
        let doc = pdf(&[ROOT]);
        let (mut guard, live, req) = fixture(doc.as_bytes());
        let binding = live.binding;
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                message_id: -1,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
            Binding {
                sha256: [0; 32],
                ..binding
            },
        ] {
            assert_eq!(
                EmailPdfLaunchActionBanGuard::new(invalid, LIMITS).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let stopped = Live {
            terminal: Some(Terminal::LegalHold),
            quarantined: true,
            policy: None,
            ..live
        };
        let foreign = [
            Binding {
                tenant_id: 8,
                ..binding
            },
            Binding {
                message_id: 10,
                ..binding
            },
            Binding {
                generation: Generation(2),
                ..binding
            },
            Binding {
                sha256: [1; 32],
                ..binding
            },
        ];
        for latched in [false, true] {
            if latched {
                assert_eq!(
                    guard.observe(&stopped),
                    Err(Denial::Stopped(Terminal::LegalHold))
                );
            }
            for binding in foreign {
                assert_eq!(
                    guard.check(&stopped, Request { binding, ..req }, -1, |_| unreachable!()),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    guard.observe(&Live { binding, ..stopped }),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(guard.terminal.is_some(), latched);
            }
        }
    }

    #[test]
    fn quarantine_outranks_revocation_without_disclosing_it_or_erasing_it() {
        let (mut guard, live, req) = fixture(b"");
        let held = Live {
            quarantined: true,
            terminal: Some(Terminal::Revoked),
            ..live
        };
        assert_eq!(
            guard.check(&held, req, 0, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.last_now, None);
        assert_eq!(guard.check(&held, req, 0, allow), Err(Denial::Quarantined));
        assert_eq!(
            guard.check(&live, req, 0, |_| unreachable!()),
            Err(Denial::Stopped(Terminal::Revoked))
        );
    }

    #[test]
    fn clockless_stops_only_escalate_even_during_an_outage() {
        let (mut guard, live, req) = fixture(b"");
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            let stopped = Live {
                terminal: Some(reason),
                policy: None,
                ..live
            };
            let expected = Err(Denial::Stopped(reason));
            assert_eq!(
                guard.check(&stopped, req, i64::MAX, |_| unreachable!()),
                expected
            );
            assert_eq!(
                guard.observe(&Live {
                    terminal: Some(Terminal::Disabled),
                    ..live
                }),
                expected
            );
            assert_eq!(guard.observe(&live), expected);
            assert_eq!(guard.last_now, None);
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_replay_and_content() {
        let (mut guard, live, req) = fixture(b"bad");
        for quarantined in [false, true] {
            for policy in [None, live.policy] {
                let snapshot = Live {
                    quarantined,
                    policy,
                    ..live
                };
                for now in [0, i64::MAX] {
                    assert_eq!(
                        guard.check(&snapshot, req, now, |_| Err(Denial::Forbidden)),
                        Err(Denial::Forbidden)
                    );
                }
            }
        }
        assert_eq!(guard.last_now, None);
        let doc = pdf(&[ROOT]);
        let (mut guard, live, req) = fixture(doc.as_bytes());
        let wrong = Request {
            pdf: b"wrong",
            ..req
        };
        assert_eq!(
            guard.check(&live, wrong, 0, allow),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(guard.check(&live, req, 0, allow), Ok(()));
        assert_eq!(
            guard.check(&live, req, 0, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_or_embedded_files() {
        let tight = Limits {
            max_bytes: 1024,
            max_tokens: 32,
            max_objects: 2,
            max_streams: 1,
            max_depth: 3,
            allowed_actions: GO_TO,
            allow_embedded_files: false,
        };
        for name in ["EmbeddedFile", "EmbeddedFiles", "EF", "Embedd#65dFile"] {
            let body = format!("<< /Type /{name} /Length 1 >>\nstream\nx\nendstream");
            let objects = [ROOT, &body];
            assert_eq!(inspect(&objects, LIMITS), Ok(()));
            let doc = pdf(&objects);
            let (mut guard, live, req) = fixture(doc.as_bytes());
            let snapshot = Live {
                quarantined: true,
                policy: Some(Policy {
                    tenant_id: 7,
                    limits: tight,
                }),
                ..live
            };
            assert_eq!(
                guard.check(&snapshot, req, 0, allow),
                Err(Denial::Quarantined)
            );
            assert_eq!(guard.check(&live, req, 1, allow), Err(Denial::EmbeddedFile));
            assert_eq!(guard.held_floor, tight);
            assert!(guard.receipts.is_empty());
        }
    }

    #[test]
    fn disjoint_invalid_or_foreign_policy_and_bad_clocks_never_mutate_state() {
        let doc = pdf(&[ROOT]);
        let (mut guard, live, req) = fixture(doc.as_bytes());
        let only_local = Limits {
            allowed_actions: GO_TO,
            ..LIMITS
        };
        let first = Live {
            policy: Some(Policy {
                tenant_id: 7,
                limits: only_local,
            }),
            ..live
        };
        assert_eq!(guard.check(&first, req, 1, allow), Ok(()));
        let tight = Limits {
            max_bytes: 1,
            allow_embedded_files: false,
            ..LIMITS
        };
        let disjoint = Limits {
            allowed_actions: HTTPS_URI,
            ..tight
        };
        assert_eq!(disjoint.validate(), Ok(disjoint));
        for limits in [
            disjoint,
            Limits {
                max_depth: 0,
                ..tight
            },
            Limits {
                max_objects: usize::MAX,
                ..tight
            },
            Limits {
                max_tokens: 0,
                ..tight
            },
            Limits {
                max_streams: 0,
                ..tight
            },
            Limits {
                max_bytes: 0,
                ..tight
            },
            Limits {
                allowed_actions: 0,
                ..tight
            },
            Limits {
                allowed_actions: 0xff,
                ..tight
            },
        ] {
            let snapshot = Live {
                policy: Some(Policy {
                    tenant_id: 7,
                    limits,
                }),
                ..live
            };
            assert_eq!(
                guard.check(&snapshot, req, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                limits: tight,
            }),
        ] {
            assert_eq!(
                guard.check(&Live { policy, ..live }, req, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        let snapshot = Live {
            policy: Some(Policy {
                tenant_id: 7,
                limits: tight,
            }),
            ..live
        };
        for now in [-1, 0, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                guard.check(&snapshot, req, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.held_floor, only_local);
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.receipts, [(1, 100)]);
        assert_eq!(guard.check(&live, req, 2, allow), Err(Denial::Replay));
        assert_eq!(
            guard.check(&snapshot, Request { scan_id: 2, ..req }, 2, allow),
            Err(Denial::ByteLimit)
        );
        assert_eq!(
            guard.check(&live, Request { scan_id: 2, ..req }, 3, allow),
            Err(Denial::ByteLimit)
        );
    }

    #[test]
    fn replay_is_local_and_expired_slots_are_reclaimed() {
        let doc = pdf(&[ROOT]);
        let (mut guard, live, req) = fixture(doc.as_bytes());
        for invalid in [
            Request { scan_id: 0, ..req },
            Request {
                expires_at: 0,
                ..req
            },
            Request {
                expires_at: i64::MAX,
                ..req
            },
        ] {
            assert_eq!(
                guard.check(&live, invalid, 0, allow),
                Err(Denial::InvalidScan)
            );
        }
        for id in 1..=MAX_RECEIPTS {
            let request = Request {
                scan_id: i64::try_from(id).unwrap(),
                ..req
            };
            assert_eq!(guard.check(&live, request, 0, allow), Ok(()));
        }
        let distinct = pdf(&[ROOT, "null"]);
        let (mut other, other_live, other_req) = fixture(distinct.as_bytes());
        assert_eq!(other.check(&other_live, other_req, 0, allow), Ok(()));
        assert_eq!(guard.check(&live, req, 99, allow), Err(Denial::Replay));
        let next = Request {
            scan_id: 1000,
            expires_at: 110,
            ..req
        };
        assert_eq!(guard.check(&live, next, 99, allow), Err(Denial::Capacity));
        assert_eq!(
            guard.check(&live, req, 100, allow),
            Err(Denial::InvalidScan)
        );
        assert_eq!(guard.check(&live, next, 100, allow), Ok(()));
        assert_eq!(guard.receipts, [(1000, 110)]);
        assert_eq!(
            guard.check(&live, req, 99, allow),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn security_subset_matches_canonical_sod_table() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, tail) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
    }

    #[test]
    fn requires_one_tenant_role_with_enforced_security_permissions() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mail = BTreeSet::from(["mail.security".to_owned()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let valid = |permissions: &BTreeSet<String>| {
            require_security(7, Some(7), 1, true, Some(&security), permissions, false)
        };
        assert_eq!(valid(&all), Ok(()));
        assert_eq!(valid(&mail), Ok(()));
        assert_eq!(valid(&BTreeSet::new()), Err(Denial::Forbidden));
        for (scope, roles, unconfined, global) in [
            (None, 1, true, false),
            (Some(8), 1, true, false),
            (Some(7), 0, true, false),
            (Some(7), 2, true, false),
            (Some(7), 1, false, false),
            (Some(7), 1, true, true),
        ] {
            assert_eq!(
                require_security(7, scope, roles, unconfined, Some(&security), &mail, global),
                Err(Denial::Forbidden)
            );
        }
        let audit = BTreeSet::from(["audit".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for classes in [None, Some(&audit), Some(&mixed)] {
            assert_eq!(
                require_security(7, Some(7), 1, true, classes, &mail, false),
                Err(Denial::Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "mail.*",
            "users.create",
            "audit.read",
            "unknown",
        ] {
            let mut permissions = mail.clone();
            permissions.insert(extra.to_owned());
            assert_eq!(valid(&permissions), Err(Denial::Forbidden));
        }
    }
}
