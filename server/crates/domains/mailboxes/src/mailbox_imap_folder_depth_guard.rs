//! Administrative preflight for creating one ordinary IMAP folder. Supply
//! decoded UTF-8 paths with '/' as the hierarchy separator. Use the checked
//! spelling verbatim. Never decode again or implicitly create ancestors.
//!
//! Keep one guard per trusted mailbox generation across actors and retries.
//! Serialize with hierarchy writes, recheck reach and record durable receipts
//! in the reducer. Restore the fences or rotate generation after state loss.
#![forbid(unsafe_code)]

pub use crate::folder_acl_inherit_guard::MAX_DEPTH;
pub use crate::mailbox_quota_warning_pin_guard::{Binding, Hold, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};

pub const MAX_FOLDERS: usize = 4096;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_COMPONENT_BYTES: usize = 255;
pub const MAX_REPLAYS: usize = 1024;
const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.

/// A policy may admit both kinds. A creation must select exactly one.
pub const SELECTABLE: u8 = 1;
pub const NOSELECT: u8 = 2;
const ALL_FLAGS: u8 = SELECTABLE | NOSELECT;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// Inclusive. A top-level folder is at depth one.
    pub max_depth: usize,
    /// Includes system folders, containers and the proposed folder.
    pub max_folders: usize,
    pub allowed_flags: u8,
    /// Applies to new paths. Existing non-ASCII folders still count.
    pub allow_unicode: bool,
}

impl Policy {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let allowed_flags = self.allowed_flags & live.allowed_flags;
        if live.binding != self.binding
            || !(1..=MAX_DEPTH).contains(&live.max_depth)
            || !(1..=MAX_FOLDERS).contains(&live.max_folders)
            || live.allowed_flags & !ALL_FLAGS != 0
            || allowed_flags == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            max_depth: self.max_depth.min(live.max_depth),
            max_folders: self.max_folders.min(live.max_folders),
            allowed_flags,
            allow_unicode: self.allow_unicode && live.allow_unicode,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Folder<'a> {
    pub binding: Binding,
    pub path: &'a str,
    /// Resolve from trusted role metadata. Supply canonical system roots
    /// separately from localized display labels.
    pub system: bool,
}

/// Forward known protections even on a partial read. Use None for any
/// unknown fact, including an incomplete pre-create inventory.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub inventory: Option<&'a [Folder<'a>]>,
}

/// Only path and flags are client data. The server binds the stable operation
/// digest and exclusive UTC expiry to this exact creation across retries.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub path: &'a str,
    pub flags: u8,
    pub operation_sha256: [u8; 32],
    pub expires_at: i64,
}

/// Internal categories only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidFlags,
    InvalidName,
    ReservedName,
    DuplicateName,
    MissingParent,
    DepthExceeded,
    FolderLimit,
    InvalidDigest,
    Replay,
    Capacity,
}

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test checks this projection against the source catalog.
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
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [write] = crate::USERS_CREATE;
        // Session generations are independent of the mailbox generation.
        // Never let a second assignment supply reach for a confined writer.
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

pub struct MailboxImapFolderDepthGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    used: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxImapFolderDepthGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Policy {
                binding,
                max_depth: MAX_DEPTH,
                max_folders: MAX_FOLDERS,
                allowed_flags: ALL_FLAGS,
                allow_unicode: true,
            },
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless observation grants no access. Only stronger evidence can
    /// change a terminal refusal within this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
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

    /// Evaluate with fresh sealed principals and trusted UTC Unix seconds.
    /// Success spends only this operation key until its exclusive expiry.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        if !(self.last_now..=MAX_TIME).contains(&now)
            || request.expires_at <= now
            || request.expires_at > MAX_TIME
        {
            return Err(Denial::InvalidTime);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        // A valid tightening survives a failed creation. A malformed or
        // disjoint one cannot advance time or evict any replay evidence.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|(_, expiry)| *expiry > now);
        let key = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        let mut replay = false;
        for (spent, _) in &self.used {
            replay |= *spent == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        floor.check_creation(live.inventory.ok_or(Denial::Unavailable)?, request)?;
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push((key, request.expires_at));
        Ok(())
    }
}

impl Policy {
    fn check_creation(self, inventory: &[Folder<'_>], request: Request<'_>) -> Result<(), Denial> {
        if !matches!(request.flags, SELECTABLE | NOSELECT)
            || request.flags & !self.allowed_flags != 0
        {
            return Err(Denial::InvalidFlags);
        }
        if inventory
            .len()
            .checked_add(1)
            .is_none_or(|n| n > self.max_folders)
        {
            return Err(Denial::FolderLimit);
        }
        let candidate = self.path_key(request.path, false)?;
        if !self.allow_unicode && !request.path.is_ascii() {
            return Err(Denial::InvalidName);
        }
        let mut paths = HashMap::new();
        paths
            .try_reserve(inventory.len())
            .map_err(|_| Denial::Capacity)?;
        for folder in inventory {
            if folder.binding != self.binding {
                return Err(Denial::Forbidden);
            }
            let key = self.path_key(folder.path, folder.system)?;
            if key == candidate || paths.insert(key, folder.path).is_some() {
                return Err(Denial::DuplicateName);
            }
        }

        // Check every edge after collecting the inventory, independent of
        // row order. A proposal cannot supply a missing existing parent.
        for (key, path) in paths
            .iter()
            .map(|(k, &v)| (k, v))
            .chain([(&candidate, request.path)])
        {
            if let Some((parent, _)) = key.rsplit_once('/') {
                let original = path.rsplit_once('/').ok_or(Denial::InvalidName)?.0;
                if paths.get(parent) != Some(&original) {
                    return Err(Denial::MissingParent);
                }
            }
        }
        Ok(())
    }

    fn path_key(self, path: &str, system: bool) -> Result<String, Denial> {
        if !(1..=MAX_PATH_BYTES).contains(&path.len())
            || path.contains("..")
            || path.starts_with('#')
            || validate_unfolded_value(path).is_err()
            || path.chars().any(unsafe_character)
        {
            return Err(Denial::InvalidName);
        }
        // Comparison only. Lower then upper also catches sharp S, ligatures
        // and final sigma. Bound the expanded key separately from the input.
        let mut key = String::new();
        key.try_reserve(path.len()).map_err(|_| Denial::Capacity)?;
        for c in path
            .chars()
            .flat_map(char::to_lowercase)
            .flat_map(char::to_uppercase)
        {
            let size = c.len_utf8();
            if key
                .len()
                .checked_add(size)
                .is_none_or(|n| n > MAX_PATH_BYTES)
            {
                return Err(Denial::InvalidName);
            }
            key.try_reserve(size).map_err(|_| Denial::Capacity)?;
            key.push(c);
        }
        let mut depth = 0usize;
        for (part, folded) in path.split('/').zip(key.split('/')) {
            depth = depth.checked_add(1).ok_or(Denial::DepthExceeded)?;
            if depth > self.max_depth {
                return Err(Denial::DepthExceeded);
            }
            if !(1..=MAX_COMPONENT_BYTES).contains(&part.len())
                || part.trim() != part
                || part.starts_with('.')
                || part.ends_with('.')
            {
                return Err(Denial::InvalidName);
            }
            if system {
                if depth != 1 || !part.is_ascii() || !SYSTEM_NAMES.contains(&folded) {
                    return Err(Denial::ReservedName);
                }
            } else if reserved(folded) {
                return Err(Denial::ReservedName);
            }
        }
        Ok(key)
    }
}

// The shared unfolded-value validator covers controls except HTAB, format
// controls, bidi, blank fillers and variation selectors. Also reject LIST
// wildcards, ambiguous separators, combining marks and compatibility forms.
fn unsafe_character(c: char) -> bool {
    (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\\' | '*' | '%' | ':' | '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}' | '\u{2024}'..='\u{2026}' | '\u{2044}'
            | '\u{20d0}'..='\u{20ff}' | '\u{2215}' | '\u{2216}' | '\u{29f5}'
            | '\u{29f8}' | '\u{29f9}' | '\u{3002}' | '\u{fe20}'..='\u{fe2f}'
            | '\u{fe52}' | '\u{fe68}' | '\u{ff01}'..='\u{ff61}' | '\u{fffd}'..='\u{ffff}'
            | '\u{1d400}'..='\u{1d7ff}'
        )
}

const SYSTEM_NAMES: &[&str] = &[
    "INBOX",
    "OUTBOX",
    "SENT",
    "SENT ITEMS",
    "SENT MAIL",
    "SENT MESSAGES",
    "DRAFTS",
    "TRASH",
    "DELETED ITEMS",
    "DELETED MESSAGES",
    "JUNK",
    "JUNK MAIL",
    "JUNK EMAIL",
    "SPAM",
    "ARCHIVE",
    "ALL",
    "ALL MAIL",
    "FLAGGED",
    "STARRED",
    "IMPORTANT",
];

// Compare each component independently, ignoring cosmetic separators and
// common Greek/Cyrillic lookalikes. Never confer a system role from a name.
fn reserved(folded: &str) -> bool {
    let letters = folded
        .chars()
        // Lowercasing capital dotted I introduces a combining dot.
        .filter(|c| !matches!(c, ' ' | '-' | '_' | '.' | '\u{307}'))
        .map(|c| match c {
            'Α' | 'А' => 'A',
            'Β' | 'В' => 'B',
            'С' => 'C',
            'Ε' | 'Е' => 'E',
            'Η' | 'Н' => 'H',
            'Ι' | 'І' | '1' => 'I',
            'Ј' => 'J',
            'Κ' | 'К' => 'K',
            'Μ' | 'М' => 'M',
            'Ν' => 'N',
            'Ο' | 'О' | '0' => 'O',
            'Ρ' | 'Р' => 'P',
            'Ѕ' => 'S',
            'Τ' | 'Т' => 'T',
            'Χ' | 'Х' => 'X',
            _ => c,
        });
    SYSTEM_NAMES
        .iter()
        .any(|name| letters.clone().eq(name.chars().filter(|&c| c != ' ')))
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(23).unwrap(),
            generation: Generation(4),
        }
    }

    fn guard() -> MailboxImapFolderDepthGuard {
        MailboxImapFolderDepthGuard::new(binding()).unwrap()
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            max_depth: 4,
            max_folders: 8,
            allowed_flags: ALL_FLAGS,
            allow_unicode: true,
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            state: Some(State::Active),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
            inventory: Some(&[]),
        }
    }

    fn folder(path: &str) -> Folder<'_> {
        Folder {
            binding: binding(),
            path,
            system: false,
        }
    }

    fn request(path: &str) -> Request<'_> {
        Request {
            binding: binding(),
            path,
            flags: SELECTABLE,
            operation_sha256: [1; 32],
            expires_at: 50,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, binding().tenant_id);
        Ok(())
    }

    #[test]
    fn exact_system_projection_including_shared_reads() {
        let catalog = include_str!("../../admin-identity/src/roles.rs");
        let (_, rows) = catalog.split_once("const PERM_CLASSES:").unwrap();
        let (rows, _) = rows.split_once("];").unwrap();
        let canonical: BTreeSet<_> = rows
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical.len(), SYSTEM_PERMISSIONS.len());
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_a_direct_single_role_tenant_writer_with_a_matching_session() {
        let actor = ActorId::new(11).unwrap();
        let session = (actor, Generation(9));
        let system = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["users.create".to_owned()]);
        let access = Access {
            user: session,
            admin: session,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&system),
            permissions: &permissions,
        };
        assert_ne!(session.1, binding().generation);
        assert_eq!(
            guard().check(&live(), request("Team"), 0, |t| access
                .require_direct_user(t)),
            Ok(())
        );
        let all = SYSTEM_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..access
            }
            .require_direct_user(7),
            Ok(())
        );
        for denied in [
            Access {
                direct: false,
                ..access
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..access
            },
            Access {
                admin: (actor, binding().generation),
                ..access
            },
            Access {
                admin: (ActorId::new(12).unwrap(), session.1),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                global: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
        ] {
            assert_eq!(denied.require_direct_user(7), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security".into()]),
            BTreeSet::from(["system".into(), "audit".into()]),
        ] {
            assert_eq!(
                Access {
                    classes: Some(&classes),
                    ..access
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
        for permissions in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from(["users.create".into(), "users.impersonate".into()]),
            BTreeSet::from(["users.create".into(), "sharing.manage".into()]),
            BTreeSet::from(["users.create".into(), "users.unknown".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn foreign_requests_neither_observe_nor_disclose_latches() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                MailboxImapFolderDepthGuard::new(invalid),
                Err(Forbidden)
            ));
        }
        let revoked = Snapshot {
            state: Some(State::Revoked),
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(24).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Request {
                binding: foreign,
                ..request("Team")
            };
            let wrong = Snapshot {
                binding: foreign,
                ..revoked
            };
            let never = |_| unreachable!();
            assert_eq!(g.observe(&wrong), Err(Forbidden));
            assert_eq!(g.check(&revoked, other, 0, never), Err(Forbidden));
            let quarantined = Snapshot {
                state: Some(State::Quarantined),
                ..live()
            };
            assert_eq!(g.check(&quarantined, other, 0, never), Err(Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(g.check(&revoked, request("Team"), -1, never), Err(Revoked));
            assert_eq!(g.check(&live(), other, 0, never), Err(Forbidden));
            assert_eq!(g.check(&wrong, request("Team"), 0, never), Err(Forbidden));
            assert_eq!(g.observe(&live()), Err(Revoked));
        }
    }

    #[test]
    fn clockless_partial_evidence_upgrades_only_in_precedence_order() {
        let partial = Snapshot {
            state: None,
            policy: None,
            inventory: None,
            hold: None,
            locked: None,
            immutable: None,
            ..live()
        };
        let mut g = guard();
        for (snapshot, reason) in [
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..partial
                },
                Disabled,
            ),
            (
                Snapshot {
                    state: Some(State::Revoked),
                    ..partial
                },
                Revoked,
            ),
            (
                Snapshot {
                    state: Some(State::Compromised),
                    ..partial
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..partial
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..partial
                },
                Immutable,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(&snapshot), Err(reason));
            assert_eq!(g.observe(&live()), Err(reason));
            assert_eq!(g.observe(&partial), Err(reason));
        }
        let held = Snapshot {
            hold: Some(Hold::Litigation),
            state: Some(State::Revoked),
            locked: Some(true),
            immutable: Some(true),
            ..partial
        };
        assert_eq!(
            guard().check(&held, request(""), i64::MAX, |_| unreachable!()),
            Err(LegalHold)
        );
        assert_eq!(
            g.observe(&Snapshot {
                state: Some(State::Revoked),
                ..live()
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_time_policy_and_inventory() {
        let mut g = guard();
        let initial = g.held_floor;
        let quarantined = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        for snapshot in [
            quarantined,
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                policy: None,
                ..live()
            },
            Snapshot {
                inventory: None,
                ..live()
            },
            live(),
        ] {
            for now in [-1, 10] {
                assert_eq!(
                    g.check(&snapshot, request(".."), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert!(g.held_floor == initial);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            g.check(&quarantined, request(""), -1, allow),
            Err(Quarantined)
        );
        assert_eq!(g.check(&live(), request("Team"), 0, allow), Ok(()));
    }

    #[test]
    fn rejected_creation_pins_every_limit_against_stale_policy() {
        let mut g = guard();
        let tight = Policy {
            max_depth: 2,
            max_folders: 2,
            allowed_flags: SELECTABLE,
            allow_unicode: false,
            ..policy()
        };
        let snapshot = Snapshot {
            policy: Some(tight),
            ..live()
        };
        assert_eq!(
            g.check(&snapshot, request("INBOX"), 1, allow),
            Err(ReservedName)
        );
        assert_eq!(
            g.check(&live(), request("A/B/C"), 2, allow),
            Err(DepthExceeded)
        );
        let full = [folder("A"), folder("B")];
        assert_eq!(
            g.check(
                &Snapshot {
                    inventory: Some(&full),
                    ..live()
                },
                request("C"),
                2,
                allow
            ),
            Err(FolderLimit)
        );
        let container = Request {
            flags: NOSELECT,
            ..request("A")
        };
        assert_eq!(g.check(&live(), container, 2, allow), Err(InvalidFlags));
        assert_eq!(
            g.check(&live(), request("记录"), 2, allow),
            Err(InvalidName)
        );
        assert!(g.held_floor == tight);
        let parent = [folder("A")];
        assert_eq!(
            g.check(
                &Snapshot {
                    inventory: Some(&parent),
                    ..live()
                },
                request("A/B"),
                2,
                allow
            ),
            Ok(())
        );
    }

    #[test]
    fn disjoint_and_invalid_policies_cannot_poison_limits_time_or_replay() {
        let mut g = guard();
        let first = Policy {
            allowed_flags: NOSELECT,
            ..policy()
        };
        let snapshot = Snapshot {
            policy: Some(first),
            ..live()
        };
        let create = Request {
            flags: NOSELECT,
            ..request("A")
        };
        assert_eq!(g.check(&snapshot, create, 5, allow), Ok(()));
        let disjoint = Policy {
            allowed_flags: SELECTABLE,
            max_depth: 1,
            max_folders: 1,
            allow_unicode: false,
            ..policy()
        };
        let later = Request {
            expires_at: 100,
            ..create
        };
        for invalid in [
            None,
            Some(disjoint),
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..policy()
            }),
            Some(Policy {
                allowed_flags: 0,
                ..policy()
            }),
            Some(Policy {
                allowed_flags: u8::MAX,
                ..policy()
            }),
            Some(Policy {
                max_depth: 0,
                ..policy()
            }),
            Some(Policy {
                max_depth: MAX_DEPTH + 1,
                ..policy()
            }),
            Some(Policy {
                max_folders: 0,
                ..policy()
            }),
            Some(Policy {
                max_folders: usize::MAX,
                ..policy()
            }),
        ] {
            let bad = Snapshot {
                policy: invalid,
                ..live()
            };
            assert_eq!(g.check(&bad, later, 60, allow), Err(InvalidPolicy));
            assert!(g.held_floor == first);
            assert_eq!((g.last_now, g.used.len()), (5, 1));
            assert_eq!(g.check(&snapshot, create, 5, allow), Err(Replay));
        }
        assert_eq!(g.check(&snapshot, later, 50, allow), Ok(()));
    }

    #[test]
    fn invalid_clocks_and_incomplete_evidence_fail_closed() {
        let mut g = guard();
        let initial = g.held_floor;
        for (now, expiry) in [(-1, 1), (0, 0), (2, 1), (1, i64::MAX), (i64::MAX, i64::MAX)] {
            let create = Request {
                expires_at: expiry,
                ..request("A")
            };
            assert_eq!(g.check(&live(), create, now, allow), Err(InvalidTime));
            assert!(g.held_floor == initial);
            assert_eq!(g.last_now, 0);
        }
        for snapshot in [
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                inventory: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&snapshot, request("A"), 1, allow), Err(Unavailable));
        }
        assert_eq!(g.check(&live(), request("A"), 2, allow), Ok(()));
        assert_eq!(g.check(&live(), request("A"), 1, allow), Err(InvalidTime));
    }

    #[test]
    fn replay_is_per_key_bounded_and_reclaimed_at_exclusive_expiry() {
        let mut g = guard();
        let create = |id: usize| {
            let mut digest = [0; 32];
            digest[..std::mem::size_of::<usize>()].copy_from_slice(&id.to_be_bytes());
            Request {
                operation_sha256: digest,
                expires_at: if id == 1 { 5 } else { 10 },
                ..request("A")
            }
        };
        assert_eq!(g.check(&live(), create(0), 0, allow), Err(InvalidDigest));
        for id in 1..=MAX_REPLAYS {
            assert_eq!(g.check(&live(), create(id), 1, allow), Ok(()));
        }
        let extra = create(MAX_REPLAYS + 1);
        assert_eq!(g.check(&live(), extra, 4, allow), Err(Capacity));
        assert_eq!(g.check(&live(), extra, 5, allow), Ok(()));
        assert_eq!(g.check(&live(), create(2), 5, allow), Err(Replay));
        assert_eq!(g.used.len(), MAX_REPLAYS);
        let fresh = Request {
            expires_at: 20,
            ..create(1)
        };
        assert_eq!(g.check(&live(), fresh, 10, allow), Ok(()));
        assert_eq!(g.used.len(), 1);
    }

    #[test]
    fn validates_whole_tree_in_any_order_including_system_folders() {
        let p = Policy {
            max_depth: 3,
            max_folders: 4,
            ..policy()
        };
        let inbox = Folder {
            system: true,
            ..folder("INBOX")
        };
        let inventory = [folder("A/B"), inbox, folder("A")];
        assert_eq!(p.check_creation(&inventory, request("A/B/C")), Ok(()));
        let full = [inbox, folder("A"), folder("A/B"), folder("C")];
        assert_eq!(p.check_creation(&full, request("D")), Err(FolderLimit));
        assert_eq!(
            p.check_creation(&inventory, request("A/B/C/D")),
            Err(DepthExceeded)
        );
        assert_eq!(
            p.check_creation(&inventory, request("a/B/C")),
            Err(MissingParent)
        );
        assert_eq!(
            p.check_creation(&[folder("A/B")], request("A")),
            Err(MissingParent)
        );
        assert_eq!(
            p.check_creation(&[folder("A/B/C/D")], request("A")),
            Err(DepthExceeded)
        );
        assert_eq!(
            p.check_creation(&[folder("A/../B")], request("C")),
            Err(InvalidName)
        );
        assert_eq!(
            p.check_creation(&[folder("inbox")], request("A")),
            Err(ReservedName)
        );
        let foreign = Folder {
            binding: Binding {
                generation: Generation(5),
                ..binding()
            },
            ..inbox
        };
        assert_eq!(p.check_creation(&[foreign], request("A")), Err(Forbidden));
        for flags in [0, ALL_FLAGS, 4, u8::MAX] {
            assert_eq!(
                p.check_creation(
                    &[],
                    Request {
                        flags,
                        ..request("A")
                    }
                ),
                Err(InvalidFlags)
            );
        }
    }

    #[test]
    fn rejects_folded_collisions_including_existing_and_expanding_names() {
        for (a, b) in [
            ("Team", "tEAM"),
            ("Straße", "STRASSE"),
            ("ΟΣ", "ος"),
            ("Été", "été"),
        ] {
            assert_eq!(
                policy().check_creation(&[folder(a)], request(b)),
                Err(DuplicateName)
            );
            assert_eq!(
                policy().check_creation(&[folder(a), folder(b)], request("X")),
                Err(DuplicateName)
            );
        }
        let rows = [folder("A"), folder("B"), folder("A/Reports")];
        assert_eq!(
            policy().check_creation(&rows, request("a/REPORTS")),
            Err(DuplicateName)
        );
        assert_eq!(policy().check_creation(&rows, request("B/Reports")), Ok(()));
    }

    #[test]
    fn refuses_reserved_aliases_at_any_depth() {
        for name in SYSTEM_NAMES {
            assert_eq!(
                policy().path_key(&format!("Work/{}", name.to_ascii_lowercase()), false),
                Err(ReservedName)
            );
        }
        for alias in [
            "iNbOx",
            "inbox/child",
            "A/Sent_Items",
            "Junk E-mail",
            "ALL.Mail",
            "i n b o x",
            "ІNBОX",
            "ΙΝΒΟΧ",
            "İnbox",
            "1nb0x",
            "ſent",
        ] {
            assert_eq!(policy().path_key(alias, false), Err(ReservedName));
        }
        assert_eq!(policy().path_key("A/Trash", true), Err(ReservedName));
        assert_eq!(policy().path_key("ſent", true), Err(ReservedName));
        assert_eq!(policy().path_key("A", true), Err(ReservedName));
        assert!(policy().path_key("Sent receipts", false).is_ok());
    }

    #[test]
    fn input_bounds_traversal_invisible_controls_and_separator_spoofs() {
        let p = policy();
        for bad in [
            "",
            "/",
            ".",
            "..",
            "A/.",
            "A/../B",
            "A..B",
            "/A",
            "A/",
            "A//B",
            "A /B",
            "A/ B",
            " A",
            "A.",
            "A\\B",
            "#shared",
            "A*",
            "%2e%2e",
            "Ａ",
            "a\u{2215}b",
            "a\u{ff0f}b",
            "a\u{2024}b",
            "a\u{0301}b",
        ] {
            assert_eq!(p.path_key(bad, false), Err(InvalidName));
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{00a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{2003}',
                '\u{200b}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{2800}', '\u{3164}', '\u{feff}',
                '\u{ffa0}',
            ])
        {
            assert_eq!(p.path_key(&format!("In{c}box"), false), Err(InvalidName));
        }
        assert!(p.path_key("项目/记录 2026", false).is_ok());
        assert!(p.path_key(&"a".repeat(MAX_COMPONENT_BYTES), false).is_ok());
        assert_eq!(p.path_key(&"é".repeat(128), false), Err(InvalidName));
        let p = Policy {
            max_depth: MAX_DEPTH,
            ..p
        };
        let exact = format!(
            "{}{}{}",
            format!("{}/", "a".repeat(255)).repeat(15),
            "b".repeat(254),
            "/x"
        );
        assert_eq!(exact.len(), MAX_PATH_BYTES);
        assert_eq!(p.path_key(&format!("{exact}y"), false), Err(InvalidName));
        let path = format!("{}{}", "a".repeat(255), "/x".repeat(MAX_DEPTH - 1));
        assert!(p.path_key(&path, false).is_ok());
        assert_eq!(p.path_key(&format!("{path}/x"), false), Err(DepthExceeded));
        assert!(p.path_key(&exact, false).is_ok());
        assert_eq!(
            p.path_key(&"x".repeat(MAX_PATH_BYTES + 1), false),
            Err(InvalidName)
        );
    }
}
