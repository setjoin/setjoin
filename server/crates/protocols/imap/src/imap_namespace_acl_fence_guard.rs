//! RFC 2342/4314 preflight for one bound mailbox. Serialize observations and
//! commands through the same guard. Restore the fences or rotate generation
//! after loss of state. Only the decoded path and ACL arguments are client input.
//!
//! Check each candidate before advertising its namespace. Other Users is
//! lookup-only. Personal and opt-in Shared writes require a distinct grantee,
//! effective lookup and administration, and a tenant sharing manager.
//! Revalidate and audit each admitted change under the same lock in the
//! committing transaction. Map all denials to one wire failure.
#![forbid(unsafe_code)]

use crate::acl_admin_guard as acl;
use crate::acl_rights_matrix::evaluate;
use crate::list_status_guard::MAX_DEPTH;
pub use crate::namespace_acl_guard::Namespace;
use crate::namespace_acl_guard::{self as namespace, Mailbox, Prefixes};
use crate::notify_event_guard::Acl;
pub use crate::quota_root_policy_guard::Scope as Binding;
use crate::shared_namespace::{Grant, Permission};
use crate::special_use_mapper::MAX_NAME_BYTES;
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_NOW: i64 = 253_402_300_799;
const MAX_WRITES: usize = 256;
const RIGHTS: &[u8] = b"lrswipkxtea";
pub const ALL_RIGHTS: u16 = (1 << RIGHTS.len()) - 1;
const MANAGE: &str = "sharing.manage";

// Security column of admin-identity's private PERM_CLASSES, checked in tests.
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
    MANAGE,
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Full path depth, including any namespace prefix.
    pub max_depth: usize,
    pub allow_shared_write: bool,
    /// Ceiling on the resulting positive entry, in EffectiveRights::bits order.
    pub permitted_rights: u16,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_DEPTH).contains(&self.max_depth)
            || self.permitted_rights == 0
            || self.permitted_rights & !ALL_RIGHTS != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_depth: self.max_depth.min(live.max_depth),
            allow_shared_write: self.allow_shared_write && live.allow_shared_write,
            permitted_rights: self.permitted_rights & live.permitted_rights,
        }
        .validate()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Unavailable,
}

/// Directory resolution, complete ordered ACL and audit intent from the same
/// locked snapshot. Retries must use the same server-issued digest and expiry.
#[derive(Clone, Copy)]
pub struct WriteEvidence<'a> {
    pub resolved: acl::Identifier<'a>,
    pub entries: &'a [Acl<'a>],
    pub audit: acl::AuditTarget<'a>,
    pub digest: [u8; 32],
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub read_only: bool,
    pub policy: Policy,
    /// None on failed resolution. A resolved row with no owner is shared.
    pub mailbox: Option<&'a Mailbox<'a>>,
    pub write: Option<WriteEvidence<'a>>,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Namespace,
    Write(acl::Request<'a>),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub namespace: Namespace,
    pub path: &'a str,
    pub command: Command<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    DepthLimit,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Admin<'a> {
    actor: i64,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> From<&'a AdminPrincipal> for Admin<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            actor: admin.actor().get(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: admin.broadest_scope().is_none() || !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }
}

impl Admin<'_> {
    fn require_writer(self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if self.actor != binding.user_id
            || self.generation != binding.generation
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(MANAGE)
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn authorize(
    authority: &MailboxAuthority,
    admin: Option<Admin<'_>>,
    request: Request<'_>,
) -> Result<(), Denial> {
    if authority.is_owner() != (request.namespace == Namespace::Personal)
        || !(authority.has(DelegatePermission::Read) || authority.can_mutate())
    {
        return Err(Denial::AccessDenied);
    }
    if let Command::Write(_) = request.command {
        if !authority.can_mutate() || request.namespace == Namespace::OtherUsers {
            return Err(Denial::AccessDenied);
        }
        admin
            .ok_or(Denial::AccessDenied)?
            .require_writer(request.binding)?;
    }
    Ok(())
}

fn invisible(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
                | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

// The namespace lookup already rejects traversal, empty components, backslash
// and wildcards. Also exclude alternate encodings and separator lookalikes.
fn forbidden_path_char(c: char) -> bool {
    invisible(c)
        || matches!(
            c,
            '\u{2024}'
                ..='\u{2026}'
                    | '\u{2044}'
                    | '\u{2215}'
                    | '\u{2216}'
                    | '\u{29f5}'
                    | '\u{29f8}'
                    | '\u{29f9}'
                    | '\u{3002}'
                    | '\u{fe52}'
                    | '\u{fe68}'
                    | '\u{ff0e}'
                    | '\u{ff0f}'
                    | '\u{ff3c}'
                    | '\u{ff61}'
                    | '&'
                    | '"'
                    | ':'
        )
}

fn check_path(path: &str, delimiter: char, max_depth: usize) -> Result<(), Denial> {
    if path.contains(if delimiter == '/' { '.' } else { '/' })
        || path.chars().any(forbidden_path_char)
    {
        return Err(Denial::AccessDenied);
    }
    let roots = Prefixes::default();
    for (index, part) in path.split(delimiter).enumerate() {
        if index >= max_depth {
            return Err(Denial::DepthLimit);
        }
        if index != 0
            && (part.eq_ignore_ascii_case(roots.shared)
                || part.eq_ignore_ascii_case(roots.other_users))
        {
            return Err(Denial::AccessDenied);
        }
    }
    Ok(())
}

impl Snapshot<'_> {
    fn actor_acl(&self) -> Option<&Acl<'_>> {
        let row = self.mailbox?;
        let folder = row.folder;
        if folder.tenant_id != self.binding.tenant_id
            || folder.key.mailbox_id != self.binding.mailbox_id
            || folder.key.user_id != self.binding.user_id
            || folder.key.tag_id <= 0
        {
            return None;
        }
        row.acl.as_ref().filter(|a| a.folder == folder)
    }

    fn require_access(&self, request: Request<'_>) -> Result<u16, Denial> {
        let acl = self.actor_acl().ok_or(Denial::AccessDenied)?;
        let rights = evaluate(acl.grant, acl.negative_rights);
        if !rights.allows(Permission::Lookup) {
            return Err(Denial::AccessDenied);
        }
        if let Command::Write(write) = request.command {
            if self.read_only
                || write.folder != acl.folder
                || !rights.allows(Permission::Administer)
            {
                return Err(Denial::AccessDenied);
            }
        }
        Ok(rights.bits())
    }
}

fn check_write(
    row: &Mailbox<'_>,
    write: acl::Request<'_>,
    evidence: WriteEvidence<'_>,
    actor_rights: u16,
    permitted_rights: u16,
) -> Result<(), Denial> {
    if write.identifier.len() > acl::MAX_IDENTIFIER_BYTES
        || write.identifier.chars().any(invisible)
        || evidence.resolved.user_id == row.folder.key.user_id
        || evidence.entries.len() > acl::MAX_ENTRIES
    {
        return Err(Denial::AccessDenied);
    }
    let actor = evidence
        .entries
        .iter()
        .find(|a| a.folder == row.folder)
        .ok_or(Denial::AccessDenied)?;
    if evaluate(actor.grant, actor.negative_rights).bits() != actor_rights {
        return Err(Denial::AccessDenied);
    }
    let inventory = acl::Snapshot {
        folder: row.folder,
        owner_user_id: row.owner_user_id,
        shared: row.owner_user_id.is_none(),
        entries: evidence.entries,
    };
    // The RFC validator binds tenant, identifier, audit and folder, checks all
    // rows and applies +/- to the current entry before the subset check.
    let next = acl::validate(write, &inventory, evidence.resolved, evidence.audit)
        .map_err(|_| Denial::AccessDenied)?;
    if let Some(letters) = next {
        let allowed = actor_rights & permitted_rights;
        for right in letters.bytes() {
            let bit = RIGHTS
                .iter()
                .position(|&letter| letter == right)
                .and_then(|i| u32::try_from(i).ok())
                .and_then(|i| 1u16.checked_shl(i))
                .ok_or(Denial::AccessDenied)?;
            if allowed & bit == 0 {
                return Err(Denial::AccessDenied);
            }
        }
    }
    Ok(())
}

type Fingerprint = CtOutput<Sha256>;

pub struct Guard {
    binding: Binding,
    roots: namespace::Guard<'static>,
    delimiter: char,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<(Fingerprint, i64)>,
}

impl Guard {
    /// Pin the default Personal, Other Users and Shared roots and one LIST
    /// delimiter for the entire generation.
    pub fn new(binding: Binding, delimiter: char, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::AccessDenied);
        }
        let roots = namespace::Guard::new(
            binding.tenant_id,
            binding.user_id,
            delimiter,
            Prefixes::default(),
        )
        .map_err(|_| Denial::InvalidPolicy)?;
        Ok(Self {
            binding,
            roots,
            delimiter,
            terminal: None,
            held_floor: policy.validate()?,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Accept matching lifecycle events even during a failed snapshot read.
    /// Quarantine is transient. Only stronger terminal evidence can supersede
    /// a latched reason in this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        let revoked = live.state == State::Revoked
            || live
                .actor_acl()
                .is_some_and(|a| matches!(a.grant, Grant::Revoked));
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&AdminPrincipal>,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(live, request, now, || {
            require_direct_user(user, mailbox, request.binding)?;
            authorize(mailbox.authority(), admin.map(Admin::from), request)
        })
    }

    fn admit(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        let actor_rights = live.require_access(request)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Retain trusted tightening even when the command exceeds a new cap.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|(_, end)| *end > now);

        let row = live.mailbox.ok_or(Denial::Unavailable)?;
        if request.path.len() > MAX_NAME_BYTES
            || request.path != row.path
            || self.roots.lookup(row) != Ok(request.namespace)
        {
            return Err(Denial::AccessDenied);
        }
        check_path(request.path, self.delimiter, floor.max_depth)?;
        if let Command::Write(write) = request.command {
            if request.namespace == Namespace::Shared && !floor.allow_shared_write {
                return Err(Denial::AccessDenied);
            }
            let evidence = live.write.ok_or(Denial::Unavailable)?;
            check_write(row, write, evidence, actor_rights, floor.permitted_rights)?;
            self.spend(evidence, now)?;
        }
        Ok(())
    }

    fn spend(&mut self, evidence: WriteEvidence<'_>, now: i64) -> Result<(), Denial> {
        let key = Fingerprint::new(evidence.digest.into());
        if key == Fingerprint::new([0; 32].into()) {
            return Err(Denial::AccessDenied);
        }
        if evidence.expires_at <= now || evidence.expires_at > MAX_NOW {
            return Err(Denial::InvalidTime);
        }
        if self.spent.iter().any(|(prior, _)| *prior == key) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_WRITES {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push((key, evidence.expires_at));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use crate::notify_event_guard::Folder;
    use acl::Operation::{DeleteAcl, SetAcl};
    use Denial::*;
    use Permission::{Administer, Lookup, Read};

    const B: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_depth: MAX_DEPTH,
        allow_shared_write: true,
        permitted_rights: ALL_RIGHTS,
    };
    const FOLDER: Folder = Folder {
        tenant_id: B.tenant_id,
        key: FolderKey {
            mailbox_id: B.mailbox_id,
            user_id: B.user_id,
            tag_id: 5,
        },
    };
    const fn actor() -> Acl<'static> {
        Acl {
            folder: FOLDER,
            grant: Grant::Active(&[Lookup, Read, Administer]),
            negative_rights: "",
        }
    }
    const ROW: Mailbox<'static> = Mailbox {
        folder: FOLDER,
        owner_user_id: None,
        path: "Shared/Team",
        acl: Some(actor()),
    };
    const READ: Request<'static> = Request {
        binding: B,
        namespace: Namespace::Shared,
        path: ROW.path,
        command: Command::Namespace,
    };
    const WRITE: acl::Request<'static> = acl::Request {
        folder: FOLDER,
        identifier: "recipient",
        operation: SetAcl("lr"),
    };
    const SET: Request<'static> = Request {
        command: Command::Write(WRITE),
        ..READ
    };
    const EVIDENCE: WriteEvidence<'static> = WriteEvidence {
        resolved: acl::Identifier {
            name: WRITE.identifier,
            tenant_id: B.tenant_id,
            user_id: 6,
        },
        entries: &[actor()],
        audit: acl::AuditTarget {
            request: WRITE,
            target_user_id: 6,
        },
        digest: [1; 32],
        expires_at: 100,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: B,
        state: State::Active,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        read_only: false,
        policy: POLICY,
        mailbox: Some(&ROW),
        write: Some(EVIDENCE),
    };

    fn guard() -> Result<Guard, Denial> {
        Guard::new(B, '/', POLICY)
    }

    fn check(
        g: &mut Guard,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.admit(&live, request, now, || Ok(()))
    }

    #[test]
    fn foreign_bindings_neither_discover_nor_install_fences() -> Result<(), Denial> {
        for binding in [
            Binding { tenant_id: 0, ..B },
            Binding {
                mailbox_id: -1,
                ..B
            },
            Binding { user_id: 0, ..B },
            Binding {
                generation: Generation(0),
                ..B
            },
        ] {
            assert_eq!(Guard::new(binding, '/', POLICY).err(), Some(AccessDenied));
        }
        let held = Snapshot {
            legal_hold: Some(true),
            ..LIVE
        };
        for binding in [
            Binding { tenant_id: 9, ..B },
            Binding { mailbox_id: 9, ..B },
            Binding { user_id: 9, ..B },
            Binding {
                generation: Generation(9),
                ..B
            },
        ] {
            let mut g = guard()?;
            let foreign = Request { binding, ..READ };
            assert_eq!(check(&mut g, held, foreign, 0), Err(AccessDenied));
            assert_eq!(g.observe(&Snapshot { binding, ..held }), Err(AccessDenied));
            let quarantine = Snapshot {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(check(&mut g, quarantine, foreign, 0), Err(AccessDenied));
            assert_eq!(g.observe(&LIVE), Ok(()));
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(check(&mut g, LIVE, foreign, 0), Err(AccessDenied));
            assert_eq!(
                check(&mut g, Snapshot { binding, ..LIVE }, READ, 0),
                Err(AccessDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_evidence_only_upgrades_and_precedes_authorization() -> Result<(), Denial> {
        let mut g = guard()?;
        let incomplete = Snapshot {
            mailbox: None,
            ..LIVE
        };
        for (live, denial) in [
            (
                Snapshot {
                    state: State::Disabled,
                    ..incomplete
                },
                Disabled,
            ),
            (
                Snapshot {
                    state: State::Revoked,
                    ..incomplete
                },
                Revoked,
            ),
            (
                Snapshot {
                    state: State::Compromised,
                    ..incomplete
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..incomplete
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..incomplete
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: Some(true),
                    state: State::Revoked,
                    ..incomplete
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.admit(&live, SET, i64::MAX, || Err(AccessDenied)),
                Err(denial)
            );
            assert_eq!(g.observe(&LIVE), Err(denial));
        }
        assert_eq!(
            g.observe(&Snapshot {
                state: State::Revoked,
                ..LIVE
            }),
            Err(LegalHold)
        );
        let revoked = Mailbox {
            acl: Some(Acl {
                grant: Grant::Revoked,
                ..actor()
            }),
            ..ROW
        };
        let mut g = guard()?;
        assert_eq!(
            g.observe(&Snapshot {
                mailbox: Some(&revoked),
                ..LIVE
            }),
            Err(Revoked)
        );
        assert_eq!(check(&mut g, LIVE, READ, 0), Err(Revoked));
        Ok(())
    }

    #[test]
    fn unauthorized_requests_cannot_probe_quarantine_policy_clock_or_inventory(
    ) -> Result<(), Denial> {
        let mut g = guard()?;
        let bad = Snapshot {
            policy: Policy {
                max_depth: 0,
                ..POLICY
            },
            write: None,
            ..LIVE
        };
        for state in [State::Active, State::Quarantined] {
            let live = Snapshot { state, ..bad };
            assert_eq!(
                g.admit(&live, SET, -1, || Err(AccessDenied)),
                Err(AccessDenied)
            );
        }
        let quarantine = Snapshot {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(check(&mut g, quarantine, READ, 20), Err(Quarantined));
        for live in [
            Snapshot {
                legal_hold: None,
                ..LIVE
            },
            Snapshot {
                immutable: None,
                ..LIVE
            },
            Snapshot {
                locked: None,
                ..LIVE
            },
            Snapshot {
                state: State::Unavailable,
                ..LIVE
            },
        ] {
            assert_eq!(check(&mut g, live, READ, 20), Err(Unavailable));
        }
        check(&mut g, LIVE, READ, 0)
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn writer_needs_one_unconfined_tenant_security_role() {
        let admin = Admin {
            actor: B.user_id,
            generation: B.generation,
            admin_scope: Some(B.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&set(&["security"])),
            permissions: &set(&[MANAGE]),
        };
        let full = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        let read = MailboxAuthority::Delegated([DelegatePermission::Read].into());
        let send = MailboxAuthority::Delegated([DelegatePermission::SendAs].into());
        assert_eq!(authorize(&full, Some(admin), SET), Ok(()));
        assert_eq!(authorize(&read, None, READ), Ok(()));
        assert_eq!(authorize(&send, None, READ), Err(AccessDenied));
        assert_eq!(authorize(&read, Some(admin), SET), Err(AccessDenied));
        assert_eq!(authorize(&full, None, SET), Err(AccessDenied));
        assert_eq!(
            authorize(&MailboxAuthority::Owner, Some(admin), SET),
            Err(AccessDenied)
        );
        let personal = Request {
            namespace: Namespace::Personal,
            ..SET
        };
        assert_eq!(
            authorize(&MailboxAuthority::Owner, Some(admin), personal),
            Ok(())
        );
        assert_eq!(authorize(&full, Some(admin), personal), Err(AccessDenied));
        let other = Request {
            namespace: Namespace::OtherUsers,
            ..SET
        };
        assert_eq!(authorize(&full, Some(admin), other), Err(AccessDenied));
        for invalid in [
            Admin { actor: 7, ..admin },
            Admin {
                generation: Generation(7),
                ..admin
            },
            Admin {
                admin_scope: None,
                ..admin
            },
            Admin {
                admin_scope: Some(7),
                ..admin
            },
            Admin { roles: 0, ..admin },
            Admin { roles: 2, ..admin },
            Admin {
                unconfined: false,
                ..admin
            },
            Admin {
                global: true,
                ..admin
            },
            Admin {
                classes: None,
                ..admin
            },
            Admin {
                classes: Some(&set(&["system"])),
                ..admin
            },
            Admin {
                classes: Some(&set(&["security", "audit"])),
                ..admin
            },
            Admin {
                permissions: &set(&["sharing.read"]),
                ..admin
            },
            Admin {
                permissions: &set(&["sharing.manage.extra"]),
                ..admin
            },
            Admin {
                permissions: &set(&[MANAGE, "users.impersonate"]),
                ..admin
            },
            Admin {
                permissions: &set(&[MANAGE, "audit.read"]),
                ..admin
            },
            Admin {
                permissions: &set(&[MANAGE, "unknown"]),
                ..admin
            },
        ] {
            assert_eq!(authorize(&full, Some(invalid), SET), Err(AccessDenied));
        }
        assert_eq!(
            Admin {
                permissions: &set(SECURITY_PERMISSIONS),
                ..admin
            }
            .require_writer(B),
            Ok(())
        );
    }

    #[test]
    fn exact_security_class_catalog() -> Result<(), Denial> {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source
            .split_once("const PERM_CLASSES:")
            .ok_or(AccessDenied)?;
        let (table, _) = source.split_once("];").ok_or(AccessDenied)?;
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .filter_map(|(key, _)| key.split('"').nth(1))
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        Ok(())
    }

    fn lookup(
        g: &mut Guard,
        namespace: Namespace,
        owner: Option<i64>,
        path: &str,
    ) -> Result<(), Denial> {
        let row = Mailbox {
            path,
            owner_user_id: owner,
            ..ROW
        };
        check(
            g,
            Snapshot {
                mailbox: Some(&row),
                ..LIVE
            },
            Request {
                namespace,
                path,
                ..READ
            },
            0,
        )
    }

    #[test]
    fn resolved_owner_and_exact_path_must_agree_with_the_namespace() -> Result<(), Denial> {
        use Namespace::*;
        let mut g = guard()?;
        lookup(&mut g, Personal, Some(B.user_id), "INBOX")?;
        lookup(&mut g, Personal, Some(B.user_id), "SharedMore/Report")?;
        lookup(&mut g, OtherUsers, Some(8), "Other Users/Team/Box")?;
        lookup(&mut g, Shared, None, "Shared/Team/收件箱")?;
        for (namespace, owner, path) in [
            (Shared, Some(B.user_id), "Shared/Team"),
            (Shared, Some(8), "Other Users/Team"),
            (OtherUsers, None, "Shared/Team"),
            (Personal, None, "INBOX"),
            (Personal, Some(B.user_id), "SHARED/Team"),
            (Personal, Some(B.user_id), "other users.Team"),
            (Personal, Some(B.user_id), "Box/Shared/Team"),
            (OtherUsers, Some(8), "Other Users/Shared/Team"),
            (Shared, None, "Shared/Other Users/Team"),
        ] {
            assert_eq!(lookup(&mut g, namespace, owner, path), Err(AccessDenied));
        }
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    path: "Shared/Else",
                    ..READ
                },
                0
            ),
            Err(AccessDenied)
        );
        Ok(())
    }

    #[test]
    fn reject_traversal_aliases_and_invisible_characters() -> Result<(), Denial> {
        let mut g = guard()?;
        for path in [
            "Shared",
            "Shared/",
            "shared/Team",
            "SharedMore/Team",
            "/Shared/Team",
            "Shared//Team",
            "Shared/./Box",
            "Shared/../INBOX",
            "Shared/a..b",
            "Shared/ Team",
            "Shared/Box ",
            "Shared/Team.Box",
            "Shared/Team\\Box",
            "Shared/%2e%2e%2fBox",
            "Shared/&AC8-Box",
            "Shared/*",
            "Shared/a\u{ff0f}b",
            "Shared/a\u{2215}b",
            "Shared/a\u{2044}b",
            "Shared/a\u{ff3c}b",
            "Shared/a\u{ff0e}b",
        ] {
            assert_eq!(
                lookup(&mut g, Namespace::Shared, None, path),
                Err(AccessDenied)
            );
        }
        let oversized = "x".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(
            lookup(&mut g, Namespace::Personal, Some(B.user_id), &oversized),
            Err(AccessDenied)
        );
        for c in [
            '\0',
            '\u{c}',
            '\r',
            '\n',
            '\u{7f}',
            '\u{80}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let path = format!("Shared/a{c}b");
            assert_eq!(
                lookup(&mut g, Namespace::Shared, None, &path),
                Err(AccessDenied)
            );
            let name = format!("a{c}b");
            let write = acl::Request {
                identifier: &name,
                ..WRITE
            };
            let evidence = WriteEvidence {
                resolved: acl::Identifier {
                    name: &name,
                    ..EVIDENCE.resolved
                },
                audit: acl::AuditTarget {
                    request: write,
                    ..EVIDENCE.audit
                },
                ..EVIDENCE
            };
            assert_eq!(
                check_write(
                    &ROW,
                    write,
                    evidence,
                    evaluate(actor().grant, "").bits(),
                    ALL_RIGHTS
                ),
                Err(AccessDenied)
            );
        }
        let mut dot = Guard::new(B, '.', POLICY)?;
        lookup(&mut dot, Namespace::Shared, None, "Shared.Team")?;
        for path in [
            "Shared..Box",
            "Shared.Team/Box",
            "Shared.Team.",
            "Shared.Other Users.Box",
        ] {
            assert_eq!(
                lookup(&mut dot, Namespace::Shared, None, path),
                Err(AccessDenied)
            );
        }
        assert_eq!(Guard::new(B, '\\', POLICY).err(), Some(InvalidPolicy));
        Ok(())
    }

    #[test]
    fn tightening_survives_refusal_and_stale_looser_policy() -> Result<(), Denial> {
        let mut g = guard()?;
        let tight = Policy {
            max_depth: 2,
            allow_shared_write: false,
            permitted_rights: 1,
        };
        let live = Snapshot {
            policy: tight,
            ..LIVE
        };
        assert_eq!(check(&mut g, live, SET, 1), Err(AccessDenied));
        check(&mut g, LIVE, READ, 2)?;
        assert_eq!(check(&mut g, LIVE, SET, 2), Err(AccessDenied));
        let deep = Mailbox {
            path: "Shared/Team/Box",
            ..ROW
        };
        assert_eq!(
            check(
                &mut g,
                Snapshot {
                    mailbox: Some(&deep),
                    ..LIVE
                },
                Request {
                    path: deep.path,
                    ..READ
                },
                2
            ),
            Err(DepthLimit)
        );
        assert!(g.held_floor == tight);
        let mut g = guard()?;
        let rights_only = Policy {
            permitted_rights: 1,
            ..POLICY
        };
        check(
            &mut g,
            Snapshot {
                policy: rights_only,
                ..LIVE
            },
            READ,
            1,
        )?;
        assert_eq!(check(&mut g, LIVE, SET, 2), Err(AccessDenied));
        assert!(g.spent.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_time_are_atomic() -> Result<(), Denial> {
        let mut g = guard()?;
        let initial = Policy {
            permitted_rights: 3,
            ..POLICY
        };
        check(
            &mut g,
            Snapshot {
                policy: initial,
                ..LIVE
            },
            SET,
            3,
        )?;
        let tighter = Policy {
            allow_shared_write: false,
            max_depth: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                permitted_rights: 4,
                ..tighter
            },
            Policy {
                permitted_rights: 0,
                ..tighter
            },
            Policy {
                permitted_rights: ALL_RIGHTS | (1 << 12),
                ..tighter
            },
            Policy {
                max_depth: 0,
                ..tighter
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..tighter
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(check(&mut g, live, READ, 200), Err(InvalidPolicy));
            assert!(g.held_floor == initial);
            assert_eq!(g.last_now, 3);
            assert_eq!(g.spent.len(), 1);
        }
        for now in [-1, 2, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Snapshot {
                        policy: tighter,
                        ..LIVE
                    },
                    READ,
                    now
                ),
                Err(InvalidTime)
            );
            assert!(g.held_floor == initial);
            assert_eq!(g.last_now, 3);
        }
        assert_eq!(check(&mut g, LIVE, SET, 4), Err(Replay));
        check(&mut g, LIVE, READ, 4)
    }

    #[test]
    fn exact_acl_and_audit_required_even_for_delete() -> Result<(), Denial> {
        let mut g = guard()?;
        for entry in [
            Acl {
                negative_rights: "-l",
                ..actor()
            },
            Acl {
                negative_rights: "-a",
                ..actor()
            },
            Acl {
                negative_rights: "-?",
                ..actor()
            },
            Acl {
                folder: Folder {
                    tenant_id: 8,
                    ..FOLDER
                },
                ..actor()
            },
        ] {
            let row = Mailbox {
                acl: Some(entry),
                ..ROW
            };
            assert_eq!(
                check(
                    &mut g,
                    Snapshot {
                        mailbox: Some(&row),
                        ..LIVE
                    },
                    SET,
                    0
                ),
                Err(AccessDenied)
            );
        }
        assert_eq!(
            check(
                &mut g,
                Snapshot {
                    read_only: true,
                    ..LIVE
                },
                SET,
                0
            ),
            Err(AccessDenied)
        );
        let masked = [Acl {
            negative_rights: "-r",
            ..actor()
        }];
        for evidence in [
            WriteEvidence {
                entries: &[],
                ..EVIDENCE
            },
            WriteEvidence {
                entries: &masked,
                ..EVIDENCE
            },
            WriteEvidence {
                resolved: acl::Identifier {
                    tenant_id: 9,
                    ..EVIDENCE.resolved
                },
                ..EVIDENCE
            },
            WriteEvidence {
                audit: acl::AuditTarget {
                    target_user_id: 9,
                    ..EVIDENCE.audit
                },
                ..EVIDENCE
            },
        ] {
            assert_eq!(
                check(
                    &mut g,
                    Snapshot {
                        write: Some(evidence),
                        ..LIVE
                    },
                    SET,
                    0
                ),
                Err(AccessDenied)
            );
        }
        let delete = acl::Request {
            operation: DeleteAcl,
            ..WRITE
        };
        let request = Request {
            command: Command::Write(delete),
            ..READ
        };
        assert_eq!(check(&mut g, LIVE, request, 0), Err(AccessDenied));
        let evidence = WriteEvidence {
            audit: acl::AuditTarget {
                request: delete,
                ..EVIDENCE.audit
            },
            ..EVIDENCE
        };
        check(
            &mut g,
            Snapshot {
                write: Some(evidence),
                ..LIVE
            },
            request,
            0,
        )
    }

    #[test]
    fn resulting_positive_rights_must_fit_policy_and_actor() -> Result<(), Denial> {
        let mut g = guard()?;
        let entries = [
            actor(),
            Acl {
                folder: Folder {
                    key: FolderKey {
                        user_id: 6,
                        ..FOLDER.key
                    },
                    ..FOLDER
                },
                grant: Grant::Active(&[Read]),
                negative_rights: "",
            },
        ];
        for (input, permitted_rights, expected) in [
            ("w", ALL_RIGHTS, Err(AccessDenied)),
            ("l?", ALL_RIGHTS, Err(AccessDenied)),
            ("+l", 1, Err(AccessDenied)),
            ("-r", 1, Ok(())),
        ] {
            let write = acl::Request {
                operation: SetAcl(input),
                ..WRITE
            };
            let evidence = WriteEvidence {
                entries: &entries,
                audit: acl::AuditTarget {
                    request: write,
                    ..EVIDENCE.audit
                },
                ..EVIDENCE
            };
            let live = Snapshot {
                write: Some(evidence),
                policy: Policy {
                    permitted_rights,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                check(
                    &mut g,
                    live,
                    Request {
                        command: Command::Write(write),
                        ..READ
                    },
                    0
                ),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn replay_is_per_key_bounded_and_reclaims_only_expired_entries() -> Result<(), Denial> {
        let mut g = guard()?;
        let live = |digest, expires_at| Snapshot {
            write: Some(WriteEvidence {
                digest,
                expires_at,
                ..EVIDENCE
            }),
            ..LIVE
        };
        assert_eq!(check(&mut g, live([0; 32], 10), SET, 0), Err(AccessDenied));
        for expiry in [0, i64::MAX] {
            assert_eq!(
                check(&mut g, live([1; 32], expiry), SET, 0),
                Err(InvalidTime)
            );
        }
        check(&mut g, LIVE, SET, 0)?;
        assert_eq!(check(&mut g, live([1; 32], 101), SET, 0), Err(Replay));
        for key in 1..MAX_WRITES {
            let mut digest = [0; 32];
            digest[0] = u8::try_from(key).map_err(|_| Capacity)?;
            check(&mut g, live(digest, 10), SET, 0)?;
        }
        assert_eq!(check(&mut g, live([2; 32], 20), SET, 9), Err(Capacity));
        check(&mut g, live([2; 32], 20), SET, 10)?;
        assert_eq!(g.spent.len(), 2);
        assert_eq!(check(&mut g, LIVE, SET, 10), Err(Replay));
        check(&mut g, LIVE, READ, 100)?;
        assert!(g.spent.is_empty());
        Ok(())
    }
}
