//! Preflight for one immutable message. Load the global floor from trusted
//! configuration and rebuild on policy changes. Only the override path accepts
//! tenant settings. A writer must recheck live authority and persist its audit.
//!
//! Supply a complete server scan, including all embedded content. The scanner
//! owns decoding, expansion limits and deadlines. A pass clears only this
//! check and cannot release a quarantine or supersede another malware verdict.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

// Match transport screening. The outermost archive counts as level one.
pub const MAX_ARCHIVE_DEPTH: u8 = 3;
pub const MAX_ATTACHMENTS: usize = 256;
pub const MAX_ARCHIVE_ENTRIES: usize = 256;
/// Maximum number of fully inspected protected documents in a single message.
pub const MAX_PASSWORD_PROTECTED: usize = 8;

/// Active content and fully scanned protected documents can never pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Action {
    Quarantine,
    Block,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub macros: Action,
    pub dde: Action,
    pub ole: Action,
    pub active_x: Action,
    pub password_protected: Action,
    /// Inclusive limits. Zero forbids the corresponding content.
    pub max_archive_depth: u8,
    /// Count across the whole message, including all nested members.
    pub max_password_protected: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidTenant,
    InvalidLimit,
    Forbidden,
    WeakerThanFloor,
}

impl Policy {
    fn validate(self) -> Result<(), PolicyError> {
        if self.max_archive_depth > MAX_ARCHIVE_DEPTH
            || self.max_password_protected > MAX_PASSWORD_PROTECTED
        {
            return Err(PolicyError::InvalidLimit);
        }
        Ok(())
    }

    fn check_floor(self, floor: Self) -> Result<(), PolicyError> {
        self.validate()?;
        if self.macros < floor.macros
            || self.dde < floor.dde
            || self.ole < floor.ole
            || self.active_x < floor.active_x
            || self.password_protected < floor.password_protected
            || self.max_archive_depth > floor.max_archive_depth
            || self.max_password_protected > floor.max_password_protected
        {
            return Err(PolicyError::WeakerThanFloor);
        }
        Ok(())
    }
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant_id: i64,
        granted: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), PolicyError> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || tenant_id <= 0
            || self.domain != Some(tenant_id)
            || self.scope.is_some_and(|scope| scope != tenant_id)
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_some_and(|classes| {
                classes.len() != 1 || !classes.contains("security")
            })
            // An unrelated unconfined role cannot widen an OU-only grant.
            || !granted("security.write", self.roles > 1)
        {
            return Err(PolicyError::Forbidden);
        }
        Ok(())
    }
}

pub struct MacroDocPolicyGuard {
    tenant_id: i64,
    policy: Policy,
}

impl MacroDocPolicyGuard {
    /// Use the independently routed tenant and the authoritative global policy.
    pub fn new(tenant_id: i64, global: Policy) -> Result<Self, PolicyError> {
        if tenant_id <= 0 {
            return Err(PolicyError::InvalidTenant);
        }
        global.validate()?;
        Ok(Self {
            tenant_id,
            policy: global,
        })
    }

    /// Both sealed principals must come from the same live admission.
    pub fn with_override(
        self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        proposed: Policy,
    ) -> Result<Self, PolicyError> {
        let access = Access {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
        };
        access.require_direct_user(self.tenant_id, |permission, require_global| {
            admin.has_permission(permission) && (!require_global || admin.global_any(&[permission]))
        })?;
        proposed.check_floor(self.policy)?;
        Ok(Self {
            policy: proposed,
            ..self
        })
    }

    /// Bind the report to the independently authorized message before walking it.
    pub fn evaluate(&self, message: Binding, report: Report<'_>) -> Decision {
        if message.tenant_id != self.tenant_id || report.binding.tenant_id != self.tenant_id {
            return Decision::Block(Reason::InvalidBinding);
        }
        let digest = CtOutput::<Sha256>::new(message.sha256.into());
        if digest == CtOutput::new([0; 32].into())
            || digest != CtOutput::new(report.binding.sha256.into())
        {
            return Decision::Block(Reason::InvalidBinding);
        }
        let mut scan = Inspection {
            policy: self.policy,
            remaining_entries: MAX_ARCHIVE_ENTRIES,
            remaining_protected: self.policy.max_password_protected,
            quarantine: None,
        };
        match scan.inspect(report.attachments, 0) {
            Err(reason) => Decision::Block(reason),
            Ok(()) => scan.quarantine.map_or(Decision::Pass, Decision::Quarantine),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    /// SHA-256 of the complete immutable message, computed by the server.
    pub sha256: [u8; 32],
}

pub struct Report<'a> {
    pub binding: Binding,
    pub attachments: Inventory<'a>,
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    /// Independent count of direct files before filtering.
    pub count: usize,
    pub files: &'a [Attachment<'a>],
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// First eight decoded bytes, or the entire shorter file.
    pub prefix: &'a [u8],
    pub content: Content<'a>,
    pub protection: Protection,
    /// Positive scanner findings apply regardless of the container type.
    pub flags: OfficeFlags,
}

#[derive(Clone, Copy)]
pub struct OfficeFlags {
    /// Includes VBA, XLM and macro-enabled packages.
    pub macros: bool,
    pub dde: bool,
    pub ole: bool,
    pub active_x: bool,
}

#[derive(Clone, Copy)]
pub enum Protection {
    Plain,
    /// Fully inspected despite password protection. Archives still block.
    PasswordProtected,
    /// Includes encryption on any archive entry.
    Encrypted,
}

#[derive(Clone, Copy)]
pub enum Content<'a> {
    /// Fully scanned non-archive.
    File,
    /// Verified OOXML structure, including all parts and relationships.
    OpenXml,
    Archive(Inventory<'a>),
    Malware,
    /// Includes unsupported, incomplete, ambiguous and failed scans.
    Unscannable,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Pass,
    Quarantine(Reason),
    Block(Reason),
}

/// Fixed internal diagnostics only. No message, filename or scanner text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidBinding,
    InvalidInventory,
    EntryLimit,
    ArchiveDepth,
    Encrypted,
    Unscannable,
    Malware,
    PasswordLimit,
    PasswordProtected,
    Macro,
    Dde,
    Ole,
    ActiveX,
}

struct Inspection {
    policy: Policy,
    remaining_entries: usize,
    remaining_protected: usize,
    quarantine: Option<Reason>,
}

impl Inspection {
    fn inspect(&mut self, inventory: Inventory<'_>, depth: u8) -> Result<(), Reason> {
        if inventory.count == 0 || inventory.count != inventory.files.len() {
            return Err(Reason::InvalidInventory);
        }
        if depth == 0 {
            if inventory.count > MAX_ATTACHMENTS {
                return Err(Reason::EntryLimit);
            }
        } else {
            self.remaining_entries = self
                .remaining_entries
                .checked_sub(inventory.count)
                .ok_or(Reason::EntryLimit)?;
        }
        for file in inventory.files {
            self.inspect_file(file, depth)?;
        }
        Ok(())
    }

    fn inspect_file(&mut self, file: &Attachment<'_>, depth: u8) -> Result<(), Reason> {
        match file.content {
            Content::Malware => return Err(Reason::Malware),
            Content::Unscannable => return Err(Reason::Unscannable),
            _ => {}
        }
        let archive = matches!(file.content, Content::Archive(_));
        match file.protection {
            Protection::Encrypted => return Err(Reason::Encrypted),
            Protection::PasswordProtected if archive => return Err(Reason::Encrypted),
            Protection::PasswordProtected => {
                self.remaining_protected = self
                    .remaining_protected
                    .checked_sub(1)
                    .ok_or(Reason::PasswordLimit)?;
                self.finding(self.policy.password_protected, Reason::PasswordProtected)?;
            }
            Protection::Plain => {}
        }

        let ole = check_magic(file)?;
        let flags = file.flags;
        for (present, action, reason) in [
            (flags.macros, self.policy.macros, Reason::Macro),
            (flags.dde, self.policy.dde, Reason::Dde),
            (flags.ole || ole, self.policy.ole, Reason::Ole),
            (flags.active_x, self.policy.active_x, Reason::ActiveX),
        ] {
            if present {
                self.finding(action, reason)?;
            }
        }
        if let Content::Archive(members) = file.content {
            let next = depth
                .checked_add(1)
                .filter(|&level| level <= self.policy.max_archive_depth)
                .ok_or(Reason::ArchiveDepth)?;
            self.inspect(members, next)?;
        }
        Ok(())
    }

    // Keep walking after quarantine. A later hard block always wins.
    fn finding(&mut self, action: Action, reason: Reason) -> Result<(), Reason> {
        if action == Action::Block {
            return Err(reason);
        }
        self.quarantine.get_or_insert(reason);
        Ok(())
    }
}

/// Cross-check scanner classification and return additional OLE evidence.
fn check_magic(file: &Attachment<'_>) -> Result<bool, Reason> {
    const OLE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
    const ZIP: &[u8] = b"PK\x03\x04";
    const OTHER_ARCHIVES: &[&[u8]] = &[b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b"];
    let prefix = file.prefix;
    if prefix.is_empty() || prefix.len() > 8 {
        return Err(Reason::Unscannable);
    }
    // A partial signature, empty ZIP or split ZIP cannot prove a clean file.
    let partial = prefix.len() < 8
        && (OLE.starts_with(prefix)
            || prefix.starts_with(b"PK")
            || OTHER_ARCHIVES.iter().any(|magic| magic.starts_with(prefix)));
    if partial || prefix.starts_with(b"PK\x05\x06") || prefix.starts_with(b"PK\x07\x08") {
        return Err(Reason::Unscannable);
    }
    let zip = prefix.starts_with(ZIP);
    if zip {
        let [_, _, _, _, _, _, lo, hi] = prefix else {
            return Err(Reason::Unscannable);
        };
        // ZIP general-purpose bits 0, 6 and 13 indicate encryption or masking.
        if u16::from_le_bytes([*lo, *hi]) & 0x2041 != 0 {
            return Err(Reason::Encrypted);
        }
    }
    let archive = zip || OTHER_ARCHIVES.iter().any(|magic| prefix.starts_with(magic));
    match file.content {
        Content::OpenXml if zip => Ok(false),
        Content::Archive(_) if archive && prefix.len() == 8 => Ok(false),
        Content::File if !archive => Ok(prefix == OLE),
        _ => Err(Reason::Unscannable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Block, Quarantine};

    const POLICY: Policy = Policy {
        macros: Quarantine,
        dde: Quarantine,
        ole: Quarantine,
        active_x: Quarantine,
        password_protected: Quarantine,
        max_archive_depth: MAX_ARCHIVE_DEPTH,
        max_password_protected: 1,
    };
    const MESSAGE: Binding = Binding {
        tenant_id: 7,
        sha256: [1; 32],
    };
    const FILE: Attachment<'static> = Attachment {
        prefix: b"document",
        content: Content::File,
        protection: Protection::Plain,
        flags: OfficeFlags {
            macros: false,
            dde: false,
            ole: false,
            active_x: false,
        },
    };
    const ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00";
    const PROTECTED: Attachment<'static> = Attachment {
        protection: Protection::PasswordProtected,
        ..FILE
    };

    fn inventory<'a>(files: &'a [Attachment<'a>]) -> Inventory<'a> {
        Inventory {
            count: files.len(),
            files,
        }
    }

    fn archive<'a>(files: &'a [Attachment<'a>]) -> Attachment<'a> {
        Attachment {
            prefix: ZIP,
            content: Content::Archive(inventory(files)),
            ..FILE
        }
    }

    fn check(policy: Policy, files: &[Attachment<'_>]) -> Decision {
        let guard = MacroDocPolicyGuard::new(MESSAGE.tenant_id, policy).unwrap();
        guard.evaluate(
            MESSAGE,
            Report {
                binding: MESSAGE,
                attachments: inventory(files),
            },
        )
    }

    fn access() -> Access<'static> {
        let principal = (ActorId::new(1).unwrap(), Generation(1));
        Access {
            user: principal,
            admin: principal,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            scope: Some(7),
            unconfined: true,
            roles: 1,
            sod: None,
        }
    }

    #[test]
    fn reject_ineligible_principals_before_permission_lookup() {
        let zero = (access().user.0, Generation(0));
        for invalid in [
            Access {
                guest: true,
                ..access()
            },
            Access {
                impersonated: true,
                ..access()
            },
            Access {
                agent: true,
                ..access()
            },
            Access {
                user: zero,
                admin: zero,
                ..access()
            },
            Access {
                admin: (access().user.0, Generation(2)),
                ..access()
            },
            Access {
                admin: (ActorId::new(2).unwrap(), Generation(1)),
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(8),
                scope: None,
                ..access()
            },
            Access {
                scope: Some(8),
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_, _| panic!("unexpected lookup")),
                Err(PolicyError::Forbidden)
            );
        }
    }

    #[test]
    fn exact_permission_security_class_and_unrestricted_role() {
        for grant in [
            "security.*",
            "security.read",
            "security.write.extra",
            "system.write",
        ] {
            assert_eq!(
                access().require_direct_user(7, |required, _| required == grant),
                Err(PolicyError::Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            let actor = Access {
                sod: Some(&classes),
                ..access()
            };
            assert_eq!(
                actor.require_direct_user(7, |_, _| panic!("unexpected lookup")),
                Err(PolicyError::Forbidden)
            );
        }
        let classes = BTreeSet::from(["security".into()]);
        let mut actor = Access {
            sod: Some(&classes),
            ..access()
        };
        let scoped = |permission: &str, global: bool| permission == "security.write" && !global;
        assert_eq!(actor.require_direct_user(7, scoped), Ok(()));
        actor.roles = 2;
        assert_eq!(
            actor.require_direct_user(7, scoped),
            Err(PolicyError::Forbidden)
        );
        assert_eq!(
            actor.require_direct_user(7, |permission, global| permission == "security.write"
                && global),
            Ok(())
        );
    }

    #[test]
    fn limits_are_inclusive_and_every_floor_dimension_is_independent() {
        let max = Policy {
            max_password_protected: MAX_PASSWORD_PROTECTED,
            ..POLICY
        };
        assert!(MacroDocPolicyGuard::new(7, max).is_ok());
        assert_eq!(
            MacroDocPolicyGuard::new(0, max).err(),
            Some(PolicyError::InvalidTenant)
        );
        for bad in [
            Policy {
                max_archive_depth: MAX_ARCHIVE_DEPTH + 1,
                ..max
            },
            Policy {
                max_password_protected: MAX_PASSWORD_PROTECTED + 1,
                ..max
            },
            Policy {
                max_password_protected: usize::MAX,
                ..max
            },
        ] {
            assert_eq!(
                MacroDocPolicyGuard::new(7, bad).err(),
                Some(PolicyError::InvalidLimit)
            );
            assert_eq!(bad.check_floor(max), Err(PolicyError::InvalidLimit));
        }
        let floor = Policy {
            macros: Block,
            dde: Block,
            ole: Block,
            active_x: Block,
            password_protected: Block,
            max_archive_depth: 1,
            max_password_protected: 0,
        };
        assert_eq!(floor.check_floor(max), Ok(()));
        assert_eq!(floor.check_floor(floor), Ok(()));
        for weaker in [
            Policy {
                macros: Quarantine,
                ..floor
            },
            Policy {
                dde: Quarantine,
                ..floor
            },
            Policy {
                ole: Quarantine,
                ..floor
            },
            Policy {
                active_x: Quarantine,
                ..floor
            },
            Policy {
                password_protected: Quarantine,
                ..floor
            },
            Policy {
                max_archive_depth: 2,
                ..floor
            },
            Policy {
                max_password_protected: 1,
                ..floor
            },
        ] {
            assert_eq!(weaker.check_floor(floor), Err(PolicyError::WeakerThanFloor));
        }
    }

    #[test]
    fn scan_is_bound_to_tenant_and_nonzero_message_digest() {
        let guard = MacroDocPolicyGuard::new(7, POLICY).unwrap();
        let evaluate = |message, binding| {
            guard.evaluate(
                message,
                Report {
                    binding,
                    attachments: inventory(&[FILE]),
                },
            )
        };
        let other = Binding {
            tenant_id: 8,
            ..MESSAGE
        };
        let zero = Binding {
            sha256: [0; 32],
            ..MESSAGE
        };
        let mut changed = MESSAGE;
        changed.sha256[31] ^= 1;
        for (message, binding) in [
            (other, MESSAGE),
            (MESSAGE, other),
            (other, other),
            (zero, zero),
            (MESSAGE, zero),
            (MESSAGE, changed),
        ] {
            assert_eq!(
                evaluate(message, binding),
                Decision::Block(Reason::InvalidBinding)
            );
        }
        assert_eq!(evaluate(MESSAGE, MESSAGE), Decision::Pass);
    }

    #[test]
    fn office_findings_apply_even_without_an_office_container() {
        let plain = FILE.flags;
        for (flags, reason) in [
            (
                OfficeFlags {
                    macros: true,
                    ..plain
                },
                Reason::Macro,
            ),
            (OfficeFlags { dde: true, ..plain }, Reason::Dde),
            (OfficeFlags { ole: true, ..plain }, Reason::Ole),
            (
                OfficeFlags {
                    active_x: true,
                    ..plain
                },
                Reason::ActiveX,
            ),
        ] {
            let file = Attachment { flags, ..FILE };
            assert_eq!(
                check(POLICY, &[archive(&[file])]),
                Decision::Quarantine(reason)
            );
        }
        let ole = Attachment {
            prefix: b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            ..FILE
        };
        assert_eq!(check(POLICY, &[ole]), Decision::Quarantine(Reason::Ole));
        let office = Attachment {
            prefix: ZIP,
            content: Content::OpenXml,
            ..FILE
        };
        assert_eq!(check(POLICY, &[office]), Decision::Pass);
        let mixed = Attachment {
            flags: OfficeFlags {
                macros: true,
                active_x: true,
                ..plain
            },
            ..office
        };
        let policy = Policy {
            active_x: Block,
            ..POLICY
        };
        assert_eq!(check(policy, &[mixed]), Decision::Block(Reason::ActiveX));
    }

    #[test]
    fn later_hard_blocks_win_even_inside_nested_archives() {
        for (file, reason) in [
            (
                Attachment {
                    content: Content::Malware,
                    ..FILE
                },
                Reason::Malware,
            ),
            (
                Attachment {
                    content: Content::Unscannable,
                    ..FILE
                },
                Reason::Unscannable,
            ),
            (
                Attachment {
                    protection: Protection::Encrypted,
                    ..archive(&[FILE])
                },
                Reason::Encrypted,
            ),
            (
                Attachment {
                    protection: Protection::PasswordProtected,
                    ..archive(&[FILE])
                },
                Reason::Encrypted,
            ),
            (
                Attachment {
                    prefix: b"PK\x03\x04\x14\x00\x01\x00",
                    ..archive(&[FILE])
                },
                Reason::Encrypted,
            ),
        ] {
            assert_eq!(
                check(POLICY, &[PROTECTED, archive(&[archive(&[file])])]),
                Decision::Block(reason)
            );
        }
    }

    #[test]
    fn password_budget_is_shared_across_siblings_and_resets_per_message() {
        let guard = MacroDocPolicyGuard::new(7, POLICY).unwrap();
        let evaluate = |files: &[Attachment<'_>]| {
            guard.evaluate(
                MESSAGE,
                Report {
                    binding: MESSAGE,
                    attachments: inventory(files),
                },
            )
        };
        let protected = archive(&[PROTECTED]);
        assert_eq!(
            evaluate(&[protected, protected]),
            Decision::Block(Reason::PasswordLimit)
        );
        assert_eq!(
            evaluate(&[protected]),
            Decision::Quarantine(Reason::PasswordProtected)
        );
        let none = Policy {
            max_password_protected: 0,
            ..POLICY
        };
        assert_eq!(
            check(none, &[PROTECTED]),
            Decision::Block(Reason::PasswordLimit)
        );
    }

    #[test]
    fn depth_and_total_member_count_are_bounded_before_descent() {
        let one = [archive(&[FILE])];
        let two = [archive(&one)];
        let three = [archive(&two)];
        assert_eq!(check(POLICY, &three), Decision::Pass);
        assert_eq!(
            check(POLICY, &[archive(&three)]),
            Decision::Block(Reason::ArchiveDepth)
        );
        let none = Policy {
            max_archive_depth: 0,
            ..POLICY
        };
        assert_eq!(check(none, &one), Decision::Block(Reason::ArchiveDepth));
        let full = [FILE; MAX_ARCHIVE_ENTRIES];
        assert_eq!(check(POLICY, &[archive(&full)]), Decision::Pass);
        assert_eq!(
            check(POLICY, &[archive(&full), archive(&[FILE])]),
            Decision::Block(Reason::EntryLimit)
        );
        assert_eq!(
            check(POLICY, &[FILE; MAX_ATTACHMENTS + 1]),
            Decision::Block(Reason::EntryLimit)
        );
    }

    #[test]
    fn partial_signatures_and_zip_encryption_bits_cannot_pass() {
        for prefix in [
            b"\xd0\xcf\x11\xe0".as_slice(),
            b"PK\x03",
            b"PK\x05\x06",
            b"Rar!\x1a",
            b"7z\xbc",
        ] {
            assert_eq!(
                check(POLICY, &[Attachment { prefix, ..FILE }]),
                Decision::Block(Reason::Unscannable)
            );
        }
        for prefix in [b"PK\x03\x04\x14\x00\x40\x00", b"PK\x03\x04\x14\x00\x00\x20"] {
            let file = Attachment {
                prefix,
                content: Content::OpenXml,
                ..FILE
            };
            assert_eq!(check(POLICY, &[file]), Decision::Block(Reason::Encrypted));
        }
    }

    #[test]
    fn missing_or_inconsistent_evidence_returns_only_fixed_codes() {
        let partial = Inventory {
            count: 2,
            files: &[FILE],
        };
        for file in [
            archive(&[]),
            Attachment {
                content: Content::Archive(partial),
                ..archive(&[FILE])
            },
        ] {
            assert_eq!(
                check(POLICY, &[file]),
                Decision::Block(Reason::InvalidInventory)
            );
        }
        for file in [
            Attachment {
                prefix: b"",
                ..FILE
            },
            Attachment {
                prefix: b"private-message",
                ..FILE
            },
            Attachment {
                prefix: ZIP,
                ..FILE
            },
            Attachment {
                prefix: b"7z\xbc\xaf\x27\x1c",
                ..FILE
            },
            Attachment {
                prefix: b"PK\x03\x04",
                ..archive(&[FILE])
            },
            Attachment {
                prefix: b"file.doc",
                ..archive(&[FILE])
            },
            Attachment {
                content: Content::OpenXml,
                ..FILE
            },
        ] {
            assert_eq!(
                format!("{:?}", check(POLICY, &[file])),
                "Block(Unscannable)"
            );
        }
    }
}
