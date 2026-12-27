//! Offline executable ban for one transport ruleset generation. Serialize live
//! observations and attempts through one guard. Restore its fences before reuse.
//! The caller supplies complete, bounded server inspections of the same immutable
//! message, including decoded names, measured sizes and archive classifications.
//! A pass clears only this rule. Sandbox and expansion checks still apply.
#![forbid(unsafe_code)]

pub use crate::attachment_ext_block_guard::{MAX_ARCHIVE_DEPTH, MAX_ATTACHMENTS, MAX_NAME_BYTES};
pub use crate::attachment_sandbox_gate::{MAX_ATTACHMENT_BYTES, MAX_EXPANDED_BYTES, PREFIX_BYTES};
use crate::authority::PIPELINE;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_MIME_BYTES: usize = 127;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub ruleset_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive across the whole message, counting containers and members.
    pub max_attachments: usize,
    /// Inclusive decoded size of each item, including archive members.
    pub max_attachment_bytes: u64,
    /// The outer container is level one. Zero forbids archives.
    pub max_archive_depth: u8,
    /// Refuse even confirmed password-protected archives that could not be opened.
    pub block_encrypted_archives: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_attachments: MAX_ATTACHMENTS,
        max_attachment_bytes: MAX_ATTACHMENT_BYTES,
        max_archive_depth: MAX_ARCHIVE_DEPTH,
        block_encrypted_archives: false,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_attachments).contains(&self.max_attachments)
            || !(1..=ceiling.max_attachment_bytes).contains(&self.max_attachment_bytes)
            || self.max_archive_depth > ceiling.max_archive_depth
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.max_attachments = self.max_attachments.min(live.max_attachments);
        self.max_attachment_bytes = self.max_attachment_bytes.min(live.max_attachment_bytes);
        self.max_archive_depth = self.max_archive_depth.min(live.max_archive_depth);
        self.block_encrypted_archives |= live.block_encrypted_archives;
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Disabled,
    Revoked,
    Quarantined,
}

/// Trusted lifecycle and policy from a single ruleset snapshot. Report known
/// terminal evidence even when the policy or other state is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub binding: Binding,
    pub attachments: Inventory<'a>,
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    /// Verified direct count before filtering. Include every file in order.
    pub count: usize,
    pub files: &'a [Attachment<'a>],
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// Basename decoded once by the MIME or archive reader.
    pub filename: &'a str,
    /// Bare media type. A declaration can never override bytes or a suffix.
    pub mime_type: &'a str,
    pub size_bytes: u64,
    /// First PREFIX_BYTES decoded bytes or the complete shorter file.
    pub prefix: &'a [u8],
    pub content: Content<'a>,
}

#[derive(Clone, Copy)]
pub enum Content<'a> {
    /// Inspector confirmed an ordinary, non-archive file.
    File,
    /// Every member was accessible, including after successful decryption.
    Archive(Inventory<'a>),
    /// Confirmed encryption hid the entire contents. Use Uninspected for a
    /// partial scan or parser failure, even if encryption was also detected.
    EncryptedArchive,
    /// Unknown type, incomplete scan, unsafe paths or any other inspection error.
    Uninspected,
}

/// The only diagnostics. Never return names, bytes, hashes or rule identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    NotEnabled,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    AttachmentCount,
    AttachmentSize,
    ExpandedSize,
    ArchiveDepth,
    EncryptedArchive,
    InvalidEvidence,
    InvalidFilename,
    DangerousExtension,
    ExecutableMagic,
    Capacity,
}

// Exact system column of admin-identity's private PERM_CLASSES. The parity
// test below covers shared reads as well as system-only grants.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "system";
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // An unrestricted role cannot widen another role's OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: None,
        })
    }

    /// Clockless lifecycle feed. Only a new generation can clear a terminal stop.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from one admission and trusted Unix seconds.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate_with(live, batch, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot,
        batch: Batch<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted batch cannot hide matching evidence or learn a latch.
        let observation = self.observe(live);
        if batch.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        authorize(self.binding.tenant_id)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;

        // Keep valid restrictions even when the message itself is refused.
        self.held_floor.tighten(policy);
        self.last_now = Some(now);
        inspect(batch.attachments, self.held_floor)
    }
}

fn inspect(root: Inventory<'_>, policy: Policy) -> Result<(), Denial> {
    let mut remaining = policy.max_attachments;
    let mut expanded = MAX_EXPANDED_BYTES;
    let mut pending = Vec::new();
    enqueue(&mut pending, root, 0, &mut remaining)?;
    while let Some((file, depth)) = pending.pop() {
        if file.size_bytes > policy.max_attachment_bytes {
            return Err(Denial::AttachmentSize);
        }
        if depth != 0 {
            expanded = expanded
                .checked_sub(file.size_bytes)
                .ok_or(Denial::ExpandedSize)?;
        }
        let size = usize::try_from(file.size_bytes).map_err(|_| Denial::InvalidEvidence)?;
        if size == 0 || file.prefix.len() != size.min(PREFIX_BYTES) {
            return Err(Denial::InvalidEvidence);
        }
        if executable(file.prefix) {
            return Err(Denial::ExecutableMagic);
        }
        let archive_name = check_filename(file.filename)?;
        if !valid_mime(file.mime_type) {
            return Err(Denial::InvalidEvidence);
        }
        let members = match file.content {
            Content::File if !archive_name && !archive_magic(file.prefix) => continue,
            Content::File | Content::Uninspected => return Err(Denial::InvalidEvidence),
            Content::Archive(members) => Some(members),
            Content::EncryptedArchive => None,
        };
        let next = depth
            .checked_add(1)
            .filter(|&level| level <= policy.max_archive_depth)
            .ok_or(Denial::ArchiveDepth)?;
        if let Some(members) = members {
            enqueue(&mut pending, members, next, &mut remaining)?;
        } else if policy.block_encrypted_archives {
            return Err(Denial::EncryptedArchive);
        }
    }
    Ok(())
}

// Charge direct counts before allocation. Reverse pushes preserve message order
// with a bounded iterative walk, even for shared or deeply nested inventories.
fn enqueue<'a>(
    pending: &mut Vec<(&'a Attachment<'a>, u8)>,
    inventory: Inventory<'a>,
    depth: u8,
    remaining: &mut usize,
) -> Result<(), Denial> {
    if inventory.count != inventory.files.len() || (depth != 0 && inventory.count == 0) {
        return Err(Denial::InvalidEvidence);
    }
    *remaining = remaining
        .checked_sub(inventory.count)
        .ok_or(Denial::AttachmentCount)?;
    pending
        .try_reserve(inventory.count)
        .map_err(|_| Denial::Capacity)?;
    for file in inventory.files.iter().rev() {
        pending.push((file, depth));
    }
    Ok(())
}

fn executable(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        [b'M', b'Z', ..]
        | [0x7f, b'E', b'L', b'F', ..]
        // Mach-O, including 32/64-bit universal binaries, in both byte orders.
        | [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..]
        | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..]
        | [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..]
        | [0xbe | 0xbf, 0xba, 0xfe, 0xca, ..]
        | [0, b'a', b's', b'm', ..]
        // Shell Link header size and the start of LinkCLSID.
        | [0x4c, 0, 0, 0, 1, 0x14, 2, 0, ..]
    ) || bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .trim_ascii_start()
        .starts_with(b"#!")
}

fn archive_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        [b'P', b'K', 3, 4, ..]
            | [b'P', b'K', 5, 6, ..]
            | [b'P', b'K', 7, 8, ..]
            | [b'R', b'a', b'r', b'!', 0x1a, 7, ..]
            | [b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, ..]
            | [0x1f, 0x8b, ..]
    )
}

fn valid_mime(value: &str) -> bool {
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    value.len() <= MAX_MIME_BYTES
        && value
            .split_once('/')
            .is_some_and(|(kind, subtype)| token(kind) && token(subtype))
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
            | '\u{2024}' | '\u{3002}' | '\u{fe52}' | '\u{ff0e}' | '\u{ff61}'
            | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Check every suffix, including active types hidden before a harmless suffix.
/// Return whether the basename itself requires archive evidence.
fn check_filename(name: &str) -> Result<bool, Denial> {
    const PROGRAMS: &[&str] = &[
        "exe", "com", "dll", "scr", "pif", "cpl", "msi", "msp", "mst", "msix", "appx", "sys",
        "drv", "ocx", "jar", "jnlp", "class", "xll", "app", "dmg", "pkg", "apk", "elf", "so",
        "dylib", "wasm", "iso", "run",
    ];
    const SCRIPTS: &[&str] = &[
        "bat", "cmd", "ps1", "ps1xml", "ps2", "ps2xml", "psc1", "psc2", "psm1", "psd1", "vb",
        "vbs", "vba", "vbe", "js", "jse", "mjs", "cjs", "ws", "wsf", "wsh", "wsc", "sh", "bash",
        "csh", "ksh", "zsh", "fish", "py", "pyw", "pl", "rb", "php", "html", "htm", "svg", "xhtml",
    ];
    const SHELL: &[&str] = &[
        "inf", "reg", "sct", "scf", "shb", "shs", "url", "website", "chm", "hlp", "diagcab", "hta",
        "lnk", "msc", "gadget", "command", "desktop",
    ];
    const HANDLERS: &[&str] = &[
        "appinstaller",
        "appxbundle",
        "msixbundle",
        "application",
        "library-ms",
        "search-ms",
        "searchconnector-ms",
        "settingcontent-ms",
    ];
    const MACROS: &[&str] = &[
        "docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "xlm", "pptm", "potm", "ppam", "ppsm",
        "sldm", "vsdm", "vssm", "vstm",
    ];
    const ARCHIVES: &[&str] = &[
        "zip", "zipx", "7z", "rar", "tar", "tgz", "cab", "gz", "bz2", "xz", "zst",
    ];
    if name.len() > MAX_NAME_BYTES || name.ends_with('.') || name.chars().any(forbidden) {
        return Err(Denial::InvalidFilename);
    }
    let (stem, suffixes) = name.split_once('.').ok_or(Denial::InvalidFilename)?;
    if stem.is_empty() || stem.trim() != stem {
        return Err(Denial::InvalidFilename);
    }
    let mut archive = false;
    for part in suffixes.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(Denial::InvalidFilename);
        }
        if [PROGRAMS, SCRIPTS, SHELL, HANDLERS, MACROS]
            .into_iter()
            .flatten()
            .any(|ext| part.eq_ignore_ascii_case(ext))
        {
            return Err(Denial::DangerousExtension);
        }
        archive |= ARCHIVES.iter().any(|ext| part.eq_ignore_ascii_case(ext));
    }
    Ok(archive)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: Binding = Binding {
        tenant_id: 7,
        ruleset_id: 13,
        generation: Generation(3),
    };
    const LIVE: Snapshot = Snapshot {
        binding: RULE,
        state: Some(State::Enabled),
        legal_hold: false,
        immutable: false,
        locked: false,
        policy: Some(Policy::MAX),
    };
    const NOTE: Attachment<'static> = Attachment {
        filename: "notes.v2.txt",
        mime_type: "text/plain",
        size_bytes: 4,
        prefix: b"safe",
        content: Content::File,
    };
    const LOCKED_ZIP: Attachment<'static> = Attachment {
        filename: "bundle.ZiP",
        mime_type: "application/octet-stream",
        prefix: b"PK\x03\x04\x14\x00\x01\x00",
        size_bytes: 8,
        content: Content::EncryptedArchive,
    };
    const STRICT: Policy = Policy {
        max_attachments: 2,
        max_attachment_bytes: 8,
        max_archive_depth: 1,
        block_encrypted_archives: true,
    };

    fn inventory<'a>(files: &'a [Attachment<'a>]) -> Inventory<'a> {
        Inventory {
            count: files.len(),
            files,
        }
    }

    fn archive<'a>(files: &'a [Attachment<'a>]) -> Attachment<'a> {
        Attachment {
            content: Content::Archive(inventory(files)),
            prefix: b"PK\x03\x04\x14\x00\x00\x00",
            ..LOCKED_ZIP
        }
    }

    fn batch<'a>(files: &'a [Attachment<'a>]) -> Batch<'a> {
        Batch {
            binding: RULE,
            attachments: inventory(files),
        }
    }

    fn check(
        guard: &mut Guard,
        policy: Policy,
        files: &[Attachment<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        guard.evaluate_with(&live, batch(files), now, |_| Ok(()))
    }

    #[test]
    fn binding_precedes_terminal_disclosure_and_misrouting_cannot_hide_a_stop() -> Result<(), Denial>
    {
        for binding in [
            Binding {
                tenant_id: 0,
                ..RULE
            },
            Binding {
                ruleset_id: -1,
                ..RULE
            },
            Binding {
                generation: Generation(0),
                ..RULE
            },
        ] {
            assert_eq!(
                Guard::new(binding, Policy::MAX).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let revoked = Snapshot {
            state: Some(State::Revoked),
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..RULE
            },
            Binding {
                ruleset_id: 12,
                ..RULE
            },
            Binding {
                generation: Generation(0),
                ..RULE
            },
            Binding {
                generation: Generation(4),
                ..RULE
            },
        ] {
            let mut guard = Guard::new(RULE, Policy::MAX)?;
            let foreign = Snapshot { binding, ..revoked };
            assert_eq!(guard.observe(&foreign), Err(Denial::InvalidBinding));
            guard.observe(&LIVE)?;
            let wrong = Batch {
                binding,
                ..batch(&[])
            };
            assert_eq!(
                guard.evaluate_with(&revoked, wrong, -1, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&foreign), Err(Denial::InvalidBinding));
            assert_eq!(
                guard.evaluate_with(&LIVE, wrong, 0, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&LIVE), Err(Denial::Revoked));
        }
        Ok(())
    }

    #[test]
    fn fences_are_clockless_and_stronger_evidence_wins() -> Result<(), Denial> {
        let disabled = Snapshot {
            state: Some(State::Disabled),
            policy: None,
            ..LIVE
        };
        let revoked = Snapshot {
            state: Some(State::Revoked),
            ..disabled
        };
        let transient = Snapshot {
            state: Some(State::Quarantined),
            ..LIVE
        };
        for (live, denial) in [
            (disabled, Denial::Disabled),
            (revoked, Denial::Revoked),
            (
                Snapshot {
                    locked: true,
                    ..revoked
                },
                Denial::Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    locked: true,
                    ..revoked
                },
                Denial::Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    immutable: true,
                    ..revoked
                },
                Denial::LegalHold,
            ),
        ] {
            let mut guard = Guard::new(RULE, Policy::MAX)?;
            assert_eq!(
                guard.evaluate_with(&live, batch(&[]), i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(
                guard.evaluate_with(&transient, batch(&[]), -1, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(guard.observe(&LIVE), Err(denial));
            assert_eq!(guard.last_now, None);
        }
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        assert_eq!(guard.observe(&disabled), Err(Denial::Disabled));
        assert_eq!(guard.observe(&revoked), Err(Denial::Revoked));
        assert_eq!(guard.observe(&disabled), Err(Denial::Revoked));
        Ok(())
    }

    #[test]
    fn invalid_clocks_transient_state_and_denied_actors_do_not_install_limits() -> Result<(), Denial>
    {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        check(&mut guard, Policy::MAX, &[], 0)?;
        check(&mut guard, Policy::MAX, &[], 3)?;
        let tight = Snapshot {
            policy: Some(STRICT),
            ..LIVE
        };
        for now in [-1, 2, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate_with(&tight, batch(&[]), now, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                guard.evaluate_with(&tight, batch(&[]), now, |_| Ok(())),
                Err(Denial::InvalidClock)
            );
        }
        for state in [None, Some(State::Quarantined)] {
            let live = Snapshot { state, ..tight };
            guard.observe(&live)?;
            assert_eq!(
                guard.evaluate_with(&live, batch(&[]), 9, |_| Ok(())),
                Err(Denial::NotEnabled)
            );
        }
        assert_eq!(
            guard.evaluate_with(&tight, batch(&[]), 9, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.last_now, Some(3));
        assert!(guard.held_floor == Policy::MAX);
        check(&mut guard, Policy::MAX, &[LOCKED_ZIP], 3)
    }

    #[test]
    fn reject_invalid_policy_atomically_even_on_empty_messages() -> Result<(), Denial> {
        for bad in [
            Policy {
                max_attachments: 0,
                ..STRICT
            },
            Policy {
                max_attachments: usize::MAX,
                ..STRICT
            },
            Policy {
                max_attachment_bytes: 0,
                ..STRICT
            },
            Policy {
                max_attachment_bytes: u64::MAX,
                ..STRICT
            },
            Policy {
                max_archive_depth: u8::MAX,
                ..STRICT
            },
        ] {
            assert_eq!(Guard::new(RULE, bad).err(), Some(Denial::InvalidPolicy));
        }
        let ceiling = Policy {
            max_attachments: 5,
            max_attachment_bytes: 100,
            max_archive_depth: 2,
            block_encrypted_archives: false,
        };
        let mut guard = Guard::new(RULE, ceiling)?;
        check(&mut guard, ceiling, &[], 1)?;
        for policy in [
            None,
            Some(Policy {
                max_attachments: 0,
                ..STRICT
            }),
            Some(Policy {
                max_attachments: 6,
                ..STRICT
            }),
            Some(Policy {
                max_attachment_bytes: 0,
                ..STRICT
            }),
            Some(Policy {
                max_attachment_bytes: 101,
                ..STRICT
            }),
            Some(Policy {
                max_archive_depth: 3,
                ..STRICT
            }),
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.evaluate_with(&live, batch(&[]), MAX_UNIX_SECONDS, |_| Ok(())),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(guard.last_now, Some(1));
            assert!(guard.held_floor == ceiling);
        }
        check(&mut guard, ceiling, &[LOCKED_ZIP], 2)
    }

    #[test]
    fn valid_floors_survive_denial_and_cannot_be_relaxed() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        check(&mut guard, Policy::MAX, &[LOCKED_ZIP], 0)?;
        assert_eq!(
            check(&mut guard, STRICT, &[LOCKED_ZIP], 1),
            Err(Denial::EncryptedArchive)
        );
        assert_eq!(
            check(&mut guard, Policy::MAX, &[LOCKED_ZIP], 1),
            Err(Denial::EncryptedArchive)
        );
        assert_eq!(
            check(&mut guard, Policy::MAX, &[NOTE; 3], 2),
            Err(Denial::AttachmentCount)
        );
        let oversized = Attachment {
            prefix: b"123456789",
            size_bytes: 9,
            ..NOTE
        };
        assert_eq!(
            check(&mut guard, Policy::MAX, &[oversized], 2),
            Err(Denial::AttachmentSize)
        );
        assert_eq!(
            check(&mut guard, Policy::MAX, &[archive(&[LOCKED_ZIP])], 2),
            Err(Denial::ArchiveDepth)
        );
        check(&mut guard, Policy::MAX, &[archive(&[NOTE])], 2)?;
        assert!(guard.held_floor == STRICT);
        let ceiling = Policy {
            block_encrypted_archives: true,
            ..Policy::MAX
        };
        let mut other = Guard::new(RULE, ceiling)?;
        assert_eq!(
            check(&mut other, Policy::MAX, &[LOCKED_ZIP], 0),
            Err(Denial::EncryptedArchive)
        );
        Ok(())
    }

    #[test]
    fn encrypted_exception_only_applies_to_inaccessible_contents() -> Result<(), Denial> {
        let strict = Policy {
            block_encrypted_archives: true,
            ..Policy::MAX
        };
        let nested = [archive(&[LOCKED_ZIP])];
        inspect(inventory(&nested), Policy::MAX)?;
        assert_eq!(
            inspect(inventory(&nested), strict),
            Err(Denial::EncryptedArchive)
        );

        // A decrypted archive must still be traversed under either policy.
        let payload = Attachment {
            filename: "hidden.cmd",
            ..NOTE
        };
        let visible = [NOTE, payload];
        let decrypted = Attachment {
            content: Content::Archive(inventory(&visible)),
            ..LOCKED_ZIP
        };
        for policy in [Policy::MAX, strict] {
            assert_eq!(
                inspect(inventory(&[decrypted]), policy),
                Err(Denial::DangerousExtension)
            );
        }
        Ok(())
    }

    #[test]
    fn executable_prefixes_override_name_and_mime_even_in_archives() {
        let signatures: &[&[u8]] = &[
            b"MZ",
            b"\x7fELF\x02",
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
            b"\xbe\xba\xfe\xca",
            b"\xca\xfe\xba\xbf",
            b"\xbf\xba\xfe\xca",
            b"#!/bin/sh",
            b"\xef\xbb\xbf \t#!",
            b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F",
            b"\0asm",
        ];
        for &prefix in signatures {
            for mime_type in ["image/png", "text/plain", "application/octet-stream"] {
                let file = Attachment {
                    filename: "holiday.png",
                    mime_type,
                    prefix,
                    size_bytes: prefix.len() as u64,
                    ..NOTE
                };
                assert_eq!(
                    inspect(inventory(&[archive(&[NOTE, file])]), Policy::MAX),
                    Err(Denial::ExecutableMagic)
                );
            }
        }
        let disguised = Attachment {
            prefix: b"MZxx",
            size_bytes: 4,
            ..LOCKED_ZIP
        };
        assert_eq!(
            inspect(inventory(&[disguised]), Policy::MAX),
            Err(Denial::ExecutableMagic)
        );
        assert!(!executable(b"ordinary MZ text"));
        assert!(!executable(b"L\0\0\0text"));
    }

    #[test]
    fn check_every_suffix_and_return_only_a_fixed_reason() -> Result<(), Denial> {
        for filename in [
            "invoice.ExE",
            "invoice.exe.pdf",
            "photo.jpg.ScR",
            "a.CmD",
            "a.bat",
            "a.ps1",
            "a.vBs",
            "a.MSI",
            "a.jar",
            "a.sh",
            "a.LnK",
            "a.Js",
            "a.DLL",
            "a.com",
            "a.hta",
            "a.url",
            "a.library-ms",
            "a.xlsM",
            "a.PiF",
            "a.cpl",
        ] {
            let file = Attachment { filename, ..NOTE };
            let result = inspect(inventory(&[NOTE, file]), Policy::MAX);
            assert_eq!(result, Err(Denial::DangerousExtension));
            assert_eq!(format!("{result:?}"), "Err(DangerousExtension)");
        }
        let exact = format!("{}a.pdf", "é".repeat(125));
        assert_eq!(exact.len(), MAX_NAME_BYTES);
        for filename in [&exact[..], "会议 记录.v2.txt", "exercise.pdf", "a.exeter"] {
            inspect(inventory(&[Attachment { filename, ..NOTE }]), Policy::MAX)?;
        }
        for filename in [
            "",
            "file",
            ".txt",
            "a..txt",
            "../bad.txt",
            "x\\y.txt",
            "x:y.txt",
            "a.exe .txt",
            "a.exe.",
            "a.exe ",
            "a\u{ff0e}exe.txt",
            &format!("b{exact}"),
        ] {
            assert_eq!(check_filename(filename), Err(Denial::InvalidFilename));
        }
        Ok(())
    }

    #[test]
    fn reject_controls_whitespace_fillers_and_selectors_in_both_fields() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\x0c',
            '\r',
            '\x7f',
            '\u{85}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{2007}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                check_filename(&format!("a{c}b.txt")),
                Err(Denial::InvalidFilename)
            );
            assert!(!valid_mime(&format!("text/pl{c}ain")));
        }
    }

    #[test]
    fn missing_or_contradictory_scan_evidence_never_qualifies_for_the_exception() {
        for file in [
            Attachment {
                size_bytes: 0,
                prefix: b"",
                ..NOTE
            },
            Attachment {
                prefix: b"sa",
                ..NOTE
            },
            Attachment {
                size_bytes: 1,
                ..NOTE
            },
            Attachment {
                mime_type: "text",
                ..NOTE
            },
            Attachment {
                mime_type: &"a".repeat(MAX_MIME_BYTES + 1),
                ..NOTE
            },
            Attachment {
                size_bytes: 1000,
                ..NOTE
            },
            Attachment {
                content: Content::Uninspected,
                ..LOCKED_ZIP
            },
            Attachment {
                filename: "archive.zip",
                ..NOTE
            },
            Attachment {
                prefix: b"PK\x03\x04",
                ..NOTE
            },
            archive(&[]),
            Attachment {
                content: Content::Archive(Inventory {
                    count: usize::MAX,
                    files: &[NOTE],
                }),
                ..LOCKED_ZIP
            },
        ] {
            assert_eq!(
                inspect(inventory(&[file]), Policy::MAX),
                Err(Denial::InvalidEvidence)
            );
        }
        assert_eq!(
            inspect(
                Inventory {
                    count: 1,
                    files: &[]
                },
                Policy::MAX
            ),
            Err(Denial::InvalidEvidence)
        );
    }

    #[test]
    fn bounded_depth_counts_and_decoded_bytes_are_inclusive_and_shared() -> Result<(), Denial> {
        let leaf = [NOTE];
        let one = [archive(&leaf)];
        let two = [archive(&one)];
        let three = [archive(&two)];
        let no_archives = Policy {
            max_archive_depth: 0,
            ..Policy::MAX
        };
        inspect(inventory(&leaf), no_archives)?;
        assert_eq!(
            inspect(inventory(&one), no_archives),
            Err(Denial::ArchiveDepth)
        );
        inspect(inventory(&three), Policy::MAX)?;
        assert_eq!(
            inspect(inventory(&[archive(&three)]), Policy::MAX),
            Err(Denial::ArchiveDepth)
        );

        inspect(inventory(&[NOTE; MAX_ATTACHMENTS]), Policy::MAX)?;
        assert_eq!(
            inspect(inventory(&[NOTE; MAX_ATTACHMENTS + 1]), Policy::MAX),
            Err(Denial::AttachmentCount)
        );
        let siblings = [archive(&leaf), archive(&leaf)];
        let cap = Policy {
            max_attachments: 3,
            ..Policy::MAX
        };
        assert_eq!(
            inspect(inventory(&siblings), cap),
            Err(Denial::AttachmentCount)
        );

        let large = Attachment {
            size_bytes: MAX_ATTACHMENT_BYTES,
            prefix: &[b'a'; PREFIX_BYTES],
            ..NOTE
        };
        let tail = Attachment {
            size_bytes: MAX_EXPANDED_BYTES - MAX_ATTACHMENT_BYTES,
            ..large
        };
        inspect(
            inventory(&[archive(&[large]), archive(&[tail])]),
            Policy::MAX,
        )?;
        assert_eq!(
            inspect(
                inventory(&[archive(&[large]), archive(&[tail, NOTE])]),
                Policy::MAX
            ),
            Err(Denial::ExpandedSize)
        );
        let huge = Attachment {
            size_bytes: u64::MAX,
            ..large
        };
        assert_eq!(
            inspect(inventory(&[huge]), Policy::MAX),
            Err(Denial::AttachmentSize)
        );
        Ok(())
    }

    #[test]
    fn system_grants_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn require_live_direct_system_pipeline_authority_before_global_lookup() -> Result<(), Denial> {
        let user = (ActorId::new(1).unwrap(), Generation(1));
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".into(), "users.read".into()]);
        let scoped = Access {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        scoped.require_direct_user(7, |_| unreachable!())?;
        for access in [
            Access { roles: 2, ..scoped },
            Access {
                admin_scope: None,
                ..scoped
            },
        ] {
            assert_eq!(
                access.require_direct_user(7, |_| false),
                Err(Denial::Forbidden)
            );
            access.require_direct_user(7, |wanted| wanted == ["mail.pipeline"])?;
        }
        let multi = Access { roles: 2, ..scoped };
        let zero = (user.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..multi
            },
            Access {
                admin: (user.0, Generation(2)),
                ..multi
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
                ..multi
            },
            Access {
                direct: false,
                ..multi
            },
            Access {
                domain: None,
                ..multi
            },
            Access {
                domain: Some(8),
                ..multi
            },
            Access {
                admin_scope: Some(8),
                ..multi
            },
            Access { roles: 0, ..multi },
            Access {
                unconfined: false,
                ..multi
            },
            Access {
                classes: None,
                ..multi
            },
            Access {
                classes: Some(&BTreeSet::new()),
                ..multi
            },
            Access {
                classes: Some(&BTreeSet::from(["security".into()])),
                ..multi
            },
            Access {
                classes: Some(&BTreeSet::from(["system".into(), "audit".into()])),
                ..multi
            },
            Access {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..multi
            },
        ] {
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "mail.pipeline.extra",
            "mail.security",
            "*",
        ] {
            let permissions = BTreeSet::from(["mail.pipeline".into(), extra.into()]);
            let bad = Access {
                permissions: &permissions,
                ..multi
            };
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        Ok(())
    }
}
