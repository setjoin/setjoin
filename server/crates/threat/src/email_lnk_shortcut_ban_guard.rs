//! Offline check of one immutable, fully decoded mail attachment. The trusted
//! reader must reject ambiguous MIME headers and incomplete decodes, and check
//! every part. Accept only a bare MIME type matching TXT, PDF, PNG or JPEG.
//! Allow numeric versions such as report.v2.pdf. Plain text must be UTF-8
//! without controls (including line breaks). Literal launcher markers count
//! even in prose. A pass cannot release quarantine or replace full format
//! validation and active-content scanning.
//!
//! Serialize observations and retries per binding. The caller owns durable
//! stops, policy floors and replay protection across processes and restarts.
#![forbid(unsafe_code)]

use crate::email_lnk_shortcut_block_guard as shortcut;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;
const MAX_MIME_BYTES: usize = 127;
// Leave space for the basename in the shared scanner's aggregate budget.
pub const MAX_BYTES: usize = shortcut::MAX_BYTES - shortcut::MAX_FILENAME_BYTES;
pub const TEXT: u8 = 1;
pub const PDF: u8 = 2;
pub const PNG: u8 = 4;
pub const JPEG: u8 = 8;
pub const ALL_TYPES: u8 = TEXT | PDF | PNG | JPEG;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub part_id: i64,
    pub generation: Generation,
    /// Server-computed Attachment::sha256 over original metadata and content.
    pub sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.part_id == other.part_id
            && self.generation == other.generation
            && self.digest() == other.digest()
    }
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// Decoded basename before cleanup.
    pub filename: &'a str,
    /// Bare MIME type without parameters.
    pub mime: &'a str,
    /// Independently measured decoded size.
    pub body_bytes: usize,
    pub body: &'a [u8],
}

impl Attachment<'_> {
    /// Length framing prevents moving bytes between name, MIME and body.
    pub fn sha256(self) -> Result<[u8; 32], Denial> {
        if self.filename.len() > shortcut::MAX_FILENAME_BYTES
            || self.mime.len() > MAX_MIME_BYTES
            || self.body.len() > MAX_BYTES
        {
            return Err(Denial::ByteLimit);
        }
        if self.body.is_empty() || self.body_bytes != self.body.len() {
            return Err(Denial::InvalidScan);
        }
        let mut hash = Sha256::new();
        for field in [self.filename, self.mime] {
            hash.update([u8::try_from(field.len()).map_err(|_| Denial::ByteLimit)?]);
            hash.update(field.as_bytes());
        }
        hash.update(self.body);
        Ok(hash.finalize().into())
    }
}

/// Declaration order sets permanent stop precedence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Stopped(Terminal),
}

/// Inclusive decoded body cap. Both masks range over ALL_TYPES only.
/// Tenant bans can narrow the safe set. No bit can enable a launcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub allowed_mask: u8,
    pub banned_mask: u8,
}

impl Limits {
    fn validated(self) -> Result<Self, Denial> {
        if !(1..=MAX_BYTES).contains(&self.max_bytes)
            || (self.allowed_mask | self.banned_mask) & !ALL_TYPES != 0
            || self.allowed_mask & !self.banned_mask == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validated()?;
        Self {
            max_bytes: self.max_bytes.min(live.max_bytes),
            allowed_mask: self.allowed_mask & live.allowed_mask,
            banned_mask: self.banned_mask | live.banned_mask,
        }
        .validated()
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
    pub state: State,
    /// Deliver trusted stops even if policy lookup failed.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued scan ID with an immutable exclusive expiry in UTC seconds.
    pub scan_id: i64,
    pub expires_at: i64,
    pub attachment: Attachment<'a>,
}

/// Internal classifications only. Never log input fields or parser errors.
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
    UnsafeFilename,
    Banned,
    TypeMismatch,
    UnsafeContent,
}

pub struct EmailLnkShortcutBanGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Limits,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

impl EmailLnkShortcutBanGuard {
    pub fn new(binding: Binding, floor: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.part_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor.validated()?,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    /// Clockless trusted lifecycle evidence. Quarantine is reversible and
    /// visible only during authorized inspection.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        match self.terminal {
            Some(reason) => Err(Denial::Stopped(reason)),
            None => Ok(()),
        }
    }

    /// Use sealed principals from the same admission and trusted UTC seconds.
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
        let floor = self.held_floor.intersect(policy.limits)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        // A valid tightening survives quarantine, replay and rejected input.
        self.held_floor = floor;
        self.last_now = Some(now);
        self.receipts.retain(|&(_, end)| now < end);
        if matches!(live.state, State::Quarantined) {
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
        let attachment = request.attachment;
        if attachment.body.len() > floor.max_bytes {
            return Err(Denial::ByteLimit);
        }
        if CtOutput::new(attachment.sha256()?.into()) != self.binding.digest() {
            return Err(Denial::InvalidBinding);
        }
        screen(attachment, floor)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

// Exact security projection of admin-identity's private PERM_CLASSES, including
// shared permissions. The parity test below detects changes to that table.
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
        admin.global_any(SECURITY_PERMISSIONS),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_any: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
) -> Result<(), Denial> {
    // With multiple roles the unconfined grant could be unrelated to mail.security.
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

// Only numeric version components may intervene between stem and suffix.
// This also excludes buried launcher extensions even with case or space tricks.
fn file_type(filename: &str, mime: &str) -> Result<u8, Denial> {
    let (stem, extension) = filename.rsplit_once('.').ok_or(Denial::UnsafeFilename)?;
    let mut parts = stem.split('.');
    let base = parts.next().ok_or(Denial::UnsafeFilename)?;
    if base.is_empty()
        || base.trim() != base
        || base.contains(['%', ';'])
        || negative_zero(filename)
        || parts.any(|part| {
            let digits = part.strip_prefix(['v', 'V']).unwrap_or(part);
            digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(Denial::UnsafeFilename);
    }
    let (_, expected, kind) = [
        ("txt", "text/plain", TEXT),
        ("pdf", "application/pdf", PDF),
        ("png", "image/png", PNG),
        ("jpg", "image/jpeg", JPEG),
        ("jpeg", "image/jpeg", JPEG),
    ]
    .into_iter()
    .find(|(suffix, _, _)| extension.eq_ignore_ascii_case(suffix))
    .ok_or(Denial::Banned)?;
    if !mime.eq_ignore_ascii_case(expected) {
        return Err(Denial::TypeMismatch);
    }
    Ok(kind)
}

fn screen(attachment: Attachment<'_>, limits: Limits) -> Result<(), Denial> {
    let Attachment {
        filename,
        mime,
        body,
        body_bytes,
    } = attachment;
    let kind = file_type(filename, mime)?;
    if kind & limits.allowed_mask & !limits.banned_mask == 0 {
        return Err(Denial::Banned);
    }
    if active_content(body) {
        return Err(Denial::UnsafeContent);
    }
    // Reuse Windows name and invisible-character checks, ShellLink, CHM,
    // OneNote, disk descriptors, and wide launcher and command markers.
    shortcut::inspect(
        shortcut::Scan::Complete {
            entry_count: 1,
            entries: &[shortcut::Entry {
                filename,
                body_bytes,
                body,
            }],
        },
        shortcut::Limits {
            max_entries: 1,
            max_bytes: shortcut::MAX_BYTES,
        },
    )
    .map_err(|reason| match reason {
        shortcut::Denial::Capacity => Denial::Capacity,
        shortcut::Denial::UnsafeFilename => Denial::UnsafeFilename,
        _ => Denial::UnsafeContent,
    })?;

    let detected = if body.starts_with(b"%PDF-") {
        PDF
    } else if body.starts_with(b"\x89PNG\r\n\x1a\n") {
        PNG
    } else if body.starts_with(b"\xff\xd8\xff") {
        JPEG
    } else if kind == TEXT && plain_text(body) {
        TEXT
    } else {
        return Err(Denial::TypeMismatch);
    };
    if detected != kind {
        return Err(Denial::TypeMismatch);
    }
    Ok(())
}

// Check short DOS magic at the start. Stronger signatures can occur after
// a decoy header. In particular, look for the ShellLink CLSID and both byte
// orders of thin and universal Mach-O without following untrusted offsets.
fn active_content(mut body: &[u8]) -> bool {
    if body.starts_with(b"MZ") {
        return true;
    }
    while let Some((&first, rest)) = body.split_first() {
        let executable = matches!(
            body.first_chunk::<4>(),
            Some(
                b"PE\0\0"
                    | b"\x7fELF"
                    | b"MZ\x90\0"
                    | b"\xfe\xed\xfa\xce"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xca\xfe\xba\xbe"
                    | b"\xbe\xba\xfe\xca"
                    | b"\xca\xfe\xba\xbf"
                    | b"\xbf\xba\xfe\xca"
            )
        );
        let launcher = match first {
            b'L' => rest.starts_with(b"\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"),
            b'[' => marker(rest, b"internetshortcut]"),
            b'<' => marker(rest, b"script"),
            _ => false,
        };
        if executable || launcher {
            return true;
        }
        body = rest;
    }
    false
}

// Match ASCII and NUL-padded wide markers without copying or resolving targets.
fn marker(rest: &[u8], suffix: &[u8]) -> bool {
    rest.iter()
        .filter(|&&b| b != 0 && !b.is_ascii_whitespace())
        .take(suffix.len())
        .map(u8::to_ascii_lowercase)
        .eq(suffix.iter().copied())
}

fn negative_zero(value: &str) -> bool {
    value.split('-').skip(1).any(|tail| {
        tail.starts_with('0')
            && tail
                .trim_start_matches('0')
                .strip_prefix('.')
                .is_some_and(|fraction| {
                    fraction.starts_with('0')
                        && !fraction
                            .trim_start_matches('0')
                            .starts_with(|c: char| c.is_ascii_digit())
                })
    })
}

fn plain_text(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    !text.trim().is_empty()
        && !text.starts_with("GIF87a")
        && !text.starts_with("GIF89a")
        && !negative_zero(text)
        && !text.chars().any(forbidden_text)
}

fn forbidden_text(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffd}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;
    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        allowed_mask: ALL_TYPES,
        banned_mask: 0,
    };
    const SAFE: Attachment<'static> = Attachment {
        filename: "notes.txt",
        mime: "text/plain",
        body_bytes: 2,
        body: b"ok",
    };

    fn policy(limits: Limits) -> Policy {
        Policy {
            tenant_id: TENANT,
            limits,
        }
    }

    fn fixture(attachment: Attachment<'_>) -> (EmailLnkShortcutBanGuard, Live, Request<'_>) {
        let binding = Binding {
            tenant_id: TENANT,
            message_id: 11,
            part_id: 3,
            generation: Generation(1),
            sha256: attachment.sha256().unwrap(),
        };
        let live = Live {
            binding,
            state: State::Active,
            policy: Some(policy(LIMITS)),
        };
        let request = Request {
            binding,
            scan_id: 1,
            expires_at: 100,
            attachment,
        };
        (
            EmailLnkShortcutBanGuard::new(binding, LIMITS).unwrap(),
            live,
            request,
        )
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, TENANT);
        Ok(())
    }

    fn scan(filename: &str, mime: &str, body: &[u8]) -> Result<(), Denial> {
        let (mut guard, live, request) = fixture(Attachment {
            filename,
            mime,
            body,
            body_bytes: body.len(),
        });
        guard.check(&live, request, 0, allow)
    }

    #[test]
    fn allows_only_matching_name_type_and_decoded_magic() {
        let samples = [
            ("会议.v2.TxT", "Text/PLAIN", "会议 -0.01".as_bytes()),
            ("report.pDf", "APPLICATION/pdf", b"%PDF-1.7"),
            ("photo.1.PnG", "image/png", b"\x89PNG\r\n\x1a\n"),
            ("photo.jPeG", "image/jpeg", b"\xff\xd8\xff\xe0"),
        ];
        for (name, mime, body) in samples {
            assert_eq!(scan(name, mime, body), Ok(()));
            for (_, other, data) in samples {
                if mime != other {
                    assert_eq!(scan(name, other, body), Err(Denial::TypeMismatch));
                    assert_eq!(scan(name, mime, data), Err(Denial::TypeMismatch));
                }
            }
        }
        assert_eq!(scan("a.jpg", "IMAGE/JPEG", b"\xff\xd8\xff"), Ok(()));
        for mime in [
            "",
            " text/plain",
            "text/plain ",
            "text/plain; name=other.lnk",
            "application/octet-stream",
            "application/x-ms-shortcut",
            "text/javascript",
            "application/hta",
            "application/x-iso9660-image",
            "application/onenote",
        ] {
            assert_eq!(scan("a.txt", mime, b"ok"), Err(Denial::TypeMismatch));
        }
        for body in [b"%PDF-".as_slice(), b"GIF89a", b"\xff", b" ", b"-0.0"] {
            assert_eq!(scan("a.txt", "text/plain", body), Err(Denial::TypeMismatch));
        }
    }

    #[test]
    fn bans_launchers_and_disguised_suffixes_even_with_clean_content() {
        for ext in "LnK UrL HTa iSo IMG vHD vHDx cHm OnE Js wsF ExE".split_ascii_whitespace() {
            for name in [
                format!("a.{ext}"),
                format!("a.txt.{ext}"),
                format!("a.{ext}.txt"),
                format!("a.{ext} .v2.txt"),
                format!("a.{ext}."),
            ] {
                assert!(scan(&name, "text/plain", b"ok").is_err());
            }
        }
        for name in [
            "",
            "a",
            ".txt",
            " x.txt",
            "a.txt ",
            "a..txt",
            "a-0.0.txt",
            "a/b.txt",
            "a\\b.txt",
            "a.txt:stream.txt",
            "a%2elnk.txt",
            "a\u{ff0e}url.txt",
        ] {
            assert!(scan(name, "text/plain", b"ok").is_err());
        }
    }

    #[test]
    fn rejects_invisibles_before_case_folding_and_in_text() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{200f}', '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{ffa0}',
            ])
        {
            assert!(scan(&format!("a{c}b.txt"), "text/plain", b"ok").is_err());
            assert!(scan("a.txt", &format!("text/pl{c}ain"), b"ok").is_err());
            assert!(scan("a.txt", "text/plain", format!("a{c}b").as_bytes()).is_err());
        }
    }

    #[test]
    fn refuses_disguised_executables_shortcuts_and_launchers() {
        for body in [
            b"MZ".as_slice(),
            b"PE\0\0",
            b"\x7fELF",
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
            b"\xbe\xba\xfe\xca",
            b"\xca\xfe\xba\xbf",
            b"\xbf\xba\xfe\xca",
            b"L\0\0\0",
            b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46",
            b"ITSF",
            b"vhdxfile",
            b"conectix",
            b"<hta:application>",
            b"<job><script>",
            b"[InTeRnEtShoRtCut]",
            b"prefix [ InternetShortcut ]",
            b"<script>",
        ] {
            assert_eq!(
                scan("memo.txt", "text/plain", body),
                Err(Denial::UnsafeContent)
            );
            assert_eq!(
                scan("a.pdf", "application/pdf", body),
                Err(Denial::UnsafeContent)
            );
        }
        let mut body = b"%PDF-1.7 ".to_vec();
        body.extend(
            "[InternetShortcut]"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(
            scan("a.pdf", "application/pdf", &body),
            Err(Denial::UnsafeContent)
        );
        let result = scan(
            "private.txt",
            "text/plain",
            b"[InternetShortcut] private content",
        );
        assert_eq!(format!("{result:?}"), "Err(UnsafeContent)");
    }

    #[test]
    fn strong_signatures_after_an_allowed_header_still_block() {
        for signature in [
            b"MZ\x90\0".as_slice(),
            b"PE\0\0",
            b"\x7fELF",
            b"\xcf\xfa\xed\xfe",
            b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46",
        ] {
            let mut body = b"%PDF-1.7".to_vec();
            body.extend_from_slice(signature);
            assert_eq!(
                scan("a.pdf", "application/pdf", &body),
                Err(Denial::UnsafeContent)
            );
        }
    }

    #[test]
    fn input_is_bounded_complete_and_bound_including_metadata() {
        let (mut guard, live, request) = fixture(SAFE);
        for attachment in [
            Attachment {
                filename: "other.txt",
                ..SAFE
            },
            Attachment {
                mime: "TEXT/PLAIN",
                ..SAFE
            },
            Attachment {
                body: b"no",
                ..SAFE
            },
        ] {
            assert_eq!(
                guard.check(
                    &live,
                    Request {
                        attachment,
                        ..request
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidBinding)
            );
        }
        for attachment in [
            Attachment {
                body_bytes: usize::MAX,
                ..SAFE
            },
            Attachment {
                body_bytes: 0,
                body: b"",
                ..SAFE
            },
        ] {
            assert_eq!(
                guard.check(
                    &live,
                    Request {
                        attachment,
                        ..request
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidScan)
            );
        }
        let long = "a".repeat(shortcut::MAX_FILENAME_BYTES + 1);
        for attachment in [
            Attachment {
                filename: &long,
                ..SAFE
            },
            Attachment {
                mime: &long,
                ..SAFE
            },
        ] {
            assert_eq!(
                guard.check(
                    &live,
                    Request {
                        attachment,
                        ..request
                    },
                    0,
                    allow
                ),
                Err(Denial::ByteLimit)
            );
        }
        assert!(guard.receipts.is_empty());
        assert_eq!(guard.check(&live, request, 0, allow), Ok(()));
    }

    #[test]
    fn binding_precedes_all_latches_and_foreign_evidence_never_sticks() {
        let (mut guard, mut live, request) = fixture(SAFE);
        let binding = live.binding;
        live.state = State::Stopped(Terminal::LegalHold);
        for foreign in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                message_id: -1,
                ..binding
            },
            Binding {
                part_id: 0,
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
            assert!(matches!(
                EmailLnkShortcutBanGuard::new(foreign, LIMITS),
                Err(Denial::InvalidBinding)
            ));
            assert_eq!(
                guard.observe(&Live {
                    binding: foreign,
                    ..live
                }),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                guard.check(
                    &live,
                    Request {
                        binding: foreign,
                        ..request
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(guard.terminal, None);
        let foreign = Binding {
            part_id: 4,
            ..binding
        };
        let other = Request {
            binding: foreign,
            ..request
        };
        live.state = State::Quarantined;
        assert_eq!(
            guard.check(&live, other, 0, allow),
            Err(Denial::InvalidBinding)
        );
        live.policy = None;
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            live.state = State::Stopped(reason);
            let stopped = Err(Denial::Stopped(reason));
            assert_eq!(
                guard.check(&live, request, -1, |_| Err(Denial::Forbidden)),
                stopped
            );
            assert_eq!(
                guard.observe(&Live {
                    state: State::Stopped(Terminal::Disabled),
                    ..live
                }),
                stopped
            );
            assert_eq!(
                guard.observe(&Live {
                    state: State::Active,
                    ..live
                }),
                stopped
            );
            assert_eq!(
                guard.check(&live, other, 0, allow),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                guard.observe(&Live {
                    binding: foreign,
                    ..live
                }),
                Err(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_replay_and_size() {
        let (mut guard, mut live, request) = fixture(SAFE);
        assert_eq!(guard.check(&live, request, 1, allow), Ok(()));
        for state in [State::Active, State::Quarantined] {
            live.state = state;
            assert_eq!(guard.observe(&live), Ok(()));
            live.policy = None;
            assert_eq!(
                guard.check(&live, request, -1, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
            live.policy = Some(policy(Limits {
                max_bytes: 1,
                ..LIMITS
            }));
            assert_eq!(
                guard.check(&live, request, 100, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.held_floor, LIMITS);
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.receipts, [(1, 100)]);
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening() {
        for (tight, reason) in [
            (
                Limits {
                    max_bytes: 1,
                    ..LIMITS
                },
                Denial::ByteLimit,
            ),
            (
                Limits {
                    banned_mask: TEXT,
                    ..LIMITS
                },
                Denial::Banned,
            ),
            (
                Limits {
                    allowed_mask: PNG,
                    ..LIMITS
                },
                Denial::Banned,
            ),
        ] {
            let (mut guard, live, request) = fixture(SAFE);
            let update = Live {
                policy: Some(policy(tight)),
                ..live
            };
            assert_eq!(guard.check(&update, request, 0, allow), Err(reason));
            assert_eq!(guard.check(&live, request, 1, allow), Err(reason));
            assert_eq!(guard.held_floor, tight);
            assert!(guard.receipts.is_empty());
        }
        let (mut guard, live, request) = fixture(SAFE);
        let tight = Limits {
            max_bytes: 2,
            banned_mask: PDF,
            allowed_mask: TEXT | PNG,
        };
        let held = Live {
            state: State::Quarantined,
            policy: Some(policy(tight)),
            ..live
        };
        assert_eq!(
            guard.check(&held, request, 0, allow),
            Err(Denial::Quarantined)
        );
        assert_eq!(guard.check(&live, request, 1, allow), Ok(()));
        assert_eq!(guard.held_floor, tight);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_time_never_commit_or_expire_receipts() {
        let (mut guard, mut live, request) = fixture(SAFE);
        let held = Limits {
            max_bytes: 8,
            allowed_mask: TEXT | PDF,
            banned_mask: PDF,
        };
        live.policy = Some(policy(held));
        assert_eq!(guard.check(&live, request, 2, allow), Ok(()));
        for valid in [
            Limits {
                max_bytes: 1,
                allowed_mask: PNG,
                ..LIMITS
            },
            Limits {
                max_bytes: 1,
                allowed_mask: PDF | PNG,
                ..LIMITS
            },
            Limits {
                max_bytes: 1,
                banned_mask: TEXT,
                ..LIMITS
            },
        ] {
            assert_eq!(valid.validated(), Ok(valid));
            live.policy = Some(policy(valid));
            assert_eq!(
                guard.check(&live, request, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for invalid in [
            None,
            Some(Policy {
                tenant_id: 8,
                limits: LIMITS,
            }),
            Some(policy(Limits {
                max_bytes: 0,
                ..LIMITS
            })),
            Some(policy(Limits {
                max_bytes: usize::MAX,
                ..LIMITS
            })),
            Some(policy(Limits {
                allowed_mask: 0,
                ..LIMITS
            })),
            Some(policy(Limits {
                allowed_mask: u8::MAX,
                ..LIMITS
            })),
            Some(policy(Limits {
                banned_mask: 128,
                ..LIMITS
            })),
            Some(policy(Limits {
                banned_mask: ALL_TYPES,
                ..LIMITS
            })),
        ] {
            live.policy = invalid;
            assert_eq!(
                guard.check(&live, request, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        live.policy = Some(policy(Limits {
            max_bytes: 1,
            ..LIMITS
        }));
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                guard.check(&live, request, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.held_floor, held);
        assert_eq!(guard.last_now, Some(2));
        assert_eq!(guard.receipts, [(1, 100)]);
        live.policy = Some(policy(LIMITS));
        assert_eq!(guard.check(&live, request, 3, allow), Err(Denial::Replay));
    }

    #[test]
    fn replay_is_local_and_expired_slots_are_reclaimed() {
        let (mut guard, live, request) = fixture(SAFE);
        for invalid in [
            Request {
                scan_id: 0,
                ..request
            },
            Request {
                expires_at: i64::MAX,
                ..request
            },
        ] {
            assert_eq!(
                guard.check(&live, invalid, 0, allow),
                Err(Denial::InvalidScan)
            );
        }
        for id in 1..=MAX_RECEIPTS {
            let scan_id = i64::try_from(id).unwrap();
            assert_eq!(
                guard.check(&live, Request { scan_id, ..request }, 0, allow),
                Ok(())
            );
        }
        let (mut other, snapshot, same_id) = fixture(Attachment {
            filename: "other.txt",
            ..SAFE
        });
        assert_eq!(other.check(&snapshot, same_id, 0, allow), Ok(()));
        assert_eq!(guard.check(&live, request, 99, allow), Err(Denial::Replay));
        let next = Request {
            scan_id: 500,
            expires_at: 101,
            ..request
        };
        assert_eq!(guard.check(&live, next, 99, allow), Err(Denial::Capacity));
        assert_eq!(
            guard.check(&live, request, 100, allow),
            Err(Denial::InvalidScan)
        );
        assert_eq!(guard.check(&live, next, 100, allow), Ok(()));
        assert_eq!(guard.receipts, [(500, 101)]);
        assert_eq!(
            guard.check(&live, request, 99, allow),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn permission_subset_matches_the_security_column_of_perm_classes() {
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
    fn requires_one_unconfined_tenant_role_and_enforced_security_class() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["audit".to_owned(), "security".to_owned()]);
        let mail = BTreeSet::from(["mail.security".to_owned()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let scope = Some(TENANT);
        let classes = Some(&security);
        let forbidden = Err(Denial::Forbidden);
        for perms in [&mail, &all] {
            assert_eq!(
                require_security(TENANT, scope, 1, true, false, classes, perms),
                Ok(())
            );
        }
        for (domain, roles, unconfined, global, sod) in [
            (None, 1, true, false, classes),
            (Some(8), 1, true, false, classes),
            (scope, 0, true, false, classes),
            (scope, 2, true, false, classes),
            (scope, 1, false, false, classes),
            (scope, 1, true, true, classes),
            (scope, 1, true, false, None),
            (scope, 1, true, false, Some(&mixed)),
        ] {
            assert_eq!(
                require_security(TENANT, domain, roles, unconfined, global, sod, &mail),
                forbidden
            );
        }
        for permission in ["users.impersonate", "audit.read", "mail.*", "unknown"] {
            let mut perms = mail.clone();
            perms.insert(permission.to_owned());
            assert_eq!(
                require_security(TENANT, scope, 1, true, false, classes, &perms),
                forbidden
            );
        }
        assert_eq!(
            require_security(TENANT, scope, 1, true, false, classes, &BTreeSet::new()),
            forbidden
        );
    }
}
