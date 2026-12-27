//! Admission for STATUS and the complete, expanded LIST-STATUS target set.
//! Share one budget per tenant and keep one guard per authenticated session
//! generation. Resolve names, permissions and status under one consistent
//! snapshot. Serialize dispatch with revocation and discard buffered output
//! on any error. This module never reads counts or formats wire responses.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use crate::special_use_mapper::MAX_NAME_BYTES;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::collections::HashSet;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::OnceLock;

// Union of the RFC 3501 and RFC 9051 base STATUS items. No extension atoms.
const ITEMS: [&str; 7] = [
    "MESSAGES",
    "RECENT",
    "UIDNEXT",
    "UIDVALIDITY",
    "UNSEEN",
    "DELETED",
    "SIZE",
];
pub const MAX_MAILBOXES: usize = crate::list_status_guard::MAX_RETURNED_FOLDERS;
pub const MAX_COST: usize = MAX_MAILBOXES * ITEMS.len();
pub const MAX_TENANT_COST: usize = 4 * MAX_COST;

/// Fixed diagnostics only. Absent, foreign and unreadable folders look alike.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    InvalidItems,
    InvalidMailbox,
    MailboxLimit,
    CostLimit,
    TenantLimit,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub session_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Session {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_mailboxes: usize,
    /// One unit per requested data item per folder, including empty folders.
    pub max_cost: usize,
}

/// Fresh host evidence. Expiry is exclusive, in Unix seconds.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub session: Session,
    pub eligible: bool,
    pub expires_at: i64,
    pub policy: Policy,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Command {
    Status,
    ListStatus,
}

/// A concrete folder resolved under the authenticated recipient. Never pass
/// a LIST pattern or take the folder key from the client.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target<'a> {
    pub folder: Folder,
    pub name: &'a str,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub command: Command,
    pub mailboxes: &'a [Target<'a>],
    pub items: &'a [&'a str],
}

/// Current ACL row, supplied independently of the request. The host must
/// resolve the folder's tenant as well as its mailbox and tag.
pub struct Acl<'a> {
    target: Target<'a>,
    generation: Generation,
    rights: &'a EffectiveRights,
}

impl<'a> Acl<'a> {
    pub fn new(
        mailbox: &MailboxPrincipal,
        target: Target<'a>,
        selectable: bool,
        rights: &'a EffectiveRights,
    ) -> Option<Self> {
        let key = target.folder.key;
        if !selectable
            || mailbox.actor().get() != key.user_id
            || mailbox.mailbox().get() != key.mailbox_id
            || mailbox.generation() == Generation(0)
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
            || !mailbox.authority().can_read()
        {
            return None;
        }
        Some(Self {
            target,
            generation: mailbox.generation(),
            rights,
        })
    }
}

pub struct TenantBudget {
    tenant_id: i64,
    limit: usize,
    active: AtomicUsize,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, limit: usize) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::AccessDenied);
        }
        if !(1..=MAX_TENANT_COST).contains(&limit) {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            limit,
            active: AtomicUsize::new(0),
        })
    }

    /// Bind once at authentication. Rotate the session on identity or
    /// generation changes, never in response to a command failure.
    pub fn bind(&self, user: &UserPrincipal, binding: Binding) -> Result<Guard<'_>, Error> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user().get() != binding.user_id
            || user.generation() != binding.generation
        {
            return Err(Error::AccessDenied);
        }
        require_direct_user(
            user.is_guest(),
            user.impersonator().is_some(),
            user.agent_grant_id().is_some(),
        )?;
        self.bind_verified(binding)
    }

    fn bind_verified(&self, binding: Binding) -> Result<Guard<'_>, Error> {
        if binding.tenant_id != self.tenant_id
            || binding.user_id <= 0
            || binding.session_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        Ok(Guard {
            tenant: self,
            binding,
            terminal: OnceLock::new(),
            last_now: AtomicI64::new(0),
        })
    }
}

fn require_direct_user(guest: bool, impersonated: bool, agent: bool) -> Result<(), Error> {
    if guest || impersonated || agent {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

pub struct Guard<'a> {
    tenant: &'a TenantBudget,
    binding: Binding,
    terminal: OnceLock<Error>,
    last_now: AtomicI64,
}

impl Guard<'_> {
    /// Also usable between commands and during a lookup. Only matching
    /// evidence can set or inspect the first terminal reason.
    pub fn observe(&self, session: Session) -> Result<(), Error> {
        if session.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        self.check_terminal()?;
        if session.revoked || session.aborted {
            return Err(*self.terminal.get_or_init(|| {
                if session.revoked {
                    Error::Revoked
                } else {
                    Error::Aborted
                }
            }));
        }
        Ok(())
    }

    fn check_terminal(&self) -> Result<(), Error> {
        match self.terminal.get() {
            Some(reason) => Err(*reason),
            None => Ok(()),
        }
    }

    /// Resolve ACLs only, never status data. Return None for an absent,
    /// ambiguous or failed lookup. No authorized prefix escapes on failure.
    pub fn plan<'acl>(
        &self,
        live: Snapshot,
        now: i64,
        request: Request<'_>,
        mut acl_for: impl FnMut(Folder) -> Option<Acl<'acl>>,
    ) -> Result<Batch<'_>, Error> {
        self.observe(live.session)?;
        if now < 0 || now < self.last_now.load(Ordering::Acquire) {
            return Err(Error::InvalidTime);
        }
        if !live.eligible {
            return Err(Error::AccessDenied);
        }
        if now >= live.expires_at {
            self.last_now.fetch_max(now, Ordering::AcqRel);
            return Err(Error::AccessDenied);
        }
        let (cost, items) = request.validate(self.binding, live.policy)?;
        let mut folders = Vec::new();
        folders
            .try_reserve_exact(request.mailboxes.len())
            .map_err(|_| Error::Unavailable)?;

        self.check_terminal()?;
        self.tenant
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                active
                    .checked_add(cost)
                    .filter(|&next| next <= self.tenant.limit)
            })
            .map_err(|_| Error::TenantLimit)?;
        let mut batch = Batch {
            guard: self,
            cost,
            folders,
            items,
        };
        for &target in request.mailboxes {
            self.check_terminal()?;
            let acl = acl_for(target.folder);
            self.check_terminal()?;
            let acl = acl.ok_or(Error::AccessDenied)?;
            if acl.target != target
                || acl.generation != self.binding.generation
                || !acl.rights.allows(Permission::Lookup)
                || !acl.rights.allows(Permission::Read)
            {
                return Err(Error::AccessDenied);
            }
            batch.folders.push(target.folder);
        }
        if self.last_now.fetch_max(now, Ordering::AcqRel) > now {
            return Err(Error::InvalidTime);
        }
        self.check_terminal()?;
        Ok(batch)
    }
}

impl Request<'_> {
    fn validate(
        self,
        binding: Binding,
        policy: Policy,
    ) -> Result<(usize, Vec<&'static str>), Error> {
        if !(1..=MAX_MAILBOXES).contains(&policy.max_mailboxes)
            || !(1..=MAX_COST).contains(&policy.max_cost)
        {
            return Err(Error::InvalidPolicy);
        }
        let count = self.mailboxes.len();
        if count == 0
            || count > policy.max_mailboxes
            || (self.command == Command::Status && count != 1)
        {
            return Err(Error::MailboxLimit);
        }
        let items = status_items(self.items)?;
        let cost = count
            .checked_mul(items.len())
            .filter(|&cost| cost <= policy.max_cost)
            .ok_or(Error::CostLimit)?;
        // Avoid pairwise comparisons of long common prefixes in LIST output.
        let mut keys = HashSet::new();
        let mut names = HashSet::new();
        keys.try_reserve(count).map_err(|_| Error::Unavailable)?;
        names.try_reserve(count).map_err(|_| Error::Unavailable)?;
        for target in self.mailboxes {
            let folder = target.folder;
            if folder.tenant_id != binding.tenant_id
                || folder.key.user_id != binding.user_id
                || folder.key.mailbox_id <= 0
                || folder.key.tag_id <= 0
            {
                return Err(Error::AccessDenied);
            }
            let name = target.name;
            if name.is_empty()
                || name.len() > MAX_NAME_BYTES
                || name.trim() != name
                || name.chars().any(forbidden)
            {
                return Err(Error::InvalidMailbox);
            }
            let name = if name.eq_ignore_ascii_case("INBOX") {
                "INBOX"
            } else {
                name
            };
            if !keys.insert((folder.key.mailbox_id, folder.key.tag_id)) || !names.insert(name) {
                return Err(Error::InvalidMailbox);
            }
        }
        Ok((cost, items))
    }
}

fn status_items(items: &[&str]) -> Result<Vec<&'static str>, Error> {
    if !(1..=ITEMS.len()).contains(&items.len()) {
        return Err(Error::InvalidItems);
    }
    let mut canonical = Vec::new();
    canonical
        .try_reserve_exact(items.len())
        .map_err(|_| Error::Unavailable)?;
    for item in items {
        let atom = ITEMS
            .into_iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(item))
            .ok_or(Error::InvalidItems)?;
        if canonical.contains(&atom) {
            return Err(Error::InvalidItems);
        }
        canonical.push(atom);
    }
    Ok(canonical)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '*' | '%' | '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

/// In-flight cost is held through the read and dispatch. Check the latch
/// before each read and again before sending the complete buffered response.
#[must_use]
pub struct Batch<'a> {
    guard: &'a Guard<'a>,
    cost: usize,
    folders: Vec<Folder>,
    items: Vec<&'static str>,
}

impl Batch<'_> {
    pub fn folders(&self) -> Result<&[Folder], Error> {
        self.guard.check_terminal()?;
        Ok(&self.folders)
    }

    pub fn items(&self) -> Result<&[&'static str], Error> {
        self.guard.check_terminal()?;
        Ok(&self.items)
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        let _ =
            self.guard
                .tenant
                .active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                    active.checked_sub(self.cost)
                });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use Error::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        user_id: 2,
        session_id: 3,
        generation: Generation(4),
    };
    const SESSION: Session = Session {
        binding: BINDING,
        revoked: false,
        aborted: false,
    };
    const LIVE: Snapshot = Snapshot {
        session: SESSION,
        eligible: true,
        expires_at: 100,
        policy: Policy {
            max_mailboxes: MAX_MAILBOXES,
            max_cost: MAX_COST,
        },
    };
    const FIRST: Target<'static> = Target {
        folder: Folder {
            tenant_id: 1,
            key: FolderKey {
                user_id: 2,
                mailbox_id: 5,
                tag_id: 6,
            },
        },
        name: "Inbox",
    };
    const SECOND: Target<'static> = Target {
        folder: Folder {
            tenant_id: 1,
            key: FolderKey {
                mailbox_id: 7,
                ..FIRST.folder.key
            },
        },
        name: "Shared/Team A",
    };
    const LIST: Request<'static> = Request {
        command: Command::ListStatus,
        mailboxes: &[FIRST, SECOND],
        items: &["unseen", "Messages"],
    };
    const STATUS: Request<'static> = Request {
        command: Command::Status,
        mailboxes: &[FIRST],
        items: &["SIZE"],
    };

    fn acl<'a>(target: Target<'a>, rights: &'a EffectiveRights) -> Acl<'a> {
        Acl {
            target,
            rights,
            generation: BINDING.generation,
        }
    }

    fn no_lookup(_: Folder) -> Option<Acl<'static>> {
        panic!("unexpected ACL lookup")
    }

    #[test]
    fn invalid_actor_binding_or_tenant_ceiling_cannot_admit() -> Result<(), Error> {
        assert_eq!(TenantBudget::new(0, 1).err(), Some(AccessDenied));
        for limit in [0, MAX_TENANT_COST + 1, usize::MAX] {
            assert_eq!(TenantBudget::new(1, limit).err(), Some(InvalidPolicy));
        }
        let tenant = TenantBudget::new(1, MAX_TENANT_COST)?;
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                session_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(tenant.bind_verified(binding).err(), Some(AccessDenied));
        }
        for (guest, impersonated, agent) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonated, agent),
                Err(AccessDenied)
            );
        }
        require_direct_user(false, false, false)
    }

    #[test]
    fn core_items_only_in_request_order() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, ITEMS.len())?;
        let guard = tenant.bind_verified(BINDING)?;
        let read = evaluate(DelegateRole::Reviewer.grant(), "");
        let request = Request {
            items: &[
                "sIzE",
                "uidnext",
                "recent",
                "UNSEEN",
                "deleted",
                "UidValidity",
                "MESSAGES",
            ],
            ..STATUS
        };
        let batch = guard.plan(LIVE, 0, request, |_| Some(acl(FIRST, &read)))?;
        assert_eq!(
            batch.items()?,
            [
                "SIZE",
                "UIDNEXT",
                "RECENT",
                "UNSEEN",
                "DELETED",
                "UIDVALIDITY",
                "MESSAGES"
            ]
        );
        drop(batch);
        for items in [
            &[][..],
            &[""],
            &["messages", "MESSAGES"],
            &["RECENT", "Recent"],
            &["HIGHESTMODSEQ"],
            &["UNKNOWN"],
            &["UIDNEXT "],
            &["MESSAGES\n"],
            &["UNSEEN\u{fe0f}"],
            &["SIZE"; 8],
        ] {
            assert_eq!(
                guard
                    .plan(LIVE, 0, Request { items, ..STATUS }, no_lookup)
                    .err(),
                Some(InvalidItems)
            );
        }
        Ok(())
    }

    #[test]
    fn exact_cost_shared_across_sessions_until_drop() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4)?;
        let guard = tenant.bind_verified(BINDING)?;
        let other_binding = Binding {
            session_id: 8,
            ..BINDING
        };
        let other = tenant.bind_verified(other_binding)?;
        let live = Snapshot {
            session: Session {
                binding: other_binding,
                ..SESSION
            },
            ..LIVE
        };
        let read = evaluate(DelegateRole::Reviewer.grant(), "");
        let batch = guard.plan(
            Snapshot {
                policy: Policy {
                    max_mailboxes: 2,
                    max_cost: 4,
                },
                ..LIVE
            },
            2,
            LIST,
            |folder| {
                LIST.mailboxes
                    .iter()
                    .find(|row| row.folder == folder)
                    .map(|&target| acl(target, &read))
            },
        )?;
        assert_eq!(batch.folders()?, [FIRST.folder, SECOND.folder]);
        assert_eq!(batch.items()?, ["UNSEEN", "MESSAGES"]);
        assert_eq!(
            other.plan(live, 2, STATUS, no_lookup).err(),
            Some(TenantLimit)
        );
        drop(batch);
        drop(other.plan(live, 1, STATUS, |_| Some(acl(FIRST, &read)))?);
        assert_eq!(tenant.active.load(Ordering::Acquire), 0);
        Ok(())
    }

    #[test]
    fn full_batch_accepts_distinct_tags_and_maximum_length_names() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, MAX_COST)?;
        let guard = tenant.bind_verified(BINDING)?;
        let read = evaluate(DelegateRole::Reviewer.grant(), "");
        let names: Vec<_> = (1..=MAX_MAILBOXES)
            .map(|tag| format!("{tag:0MAX_NAME_BYTES$}"))
            .collect();
        let targets: Vec<_> = names
            .iter()
            .zip(1_i64..)
            .map(|(name, tag_id)| {
                let mut folder = FIRST.folder;
                folder.key.tag_id = tag_id;
                Target { folder, name }
            })
            .collect();
        let request = Request {
            mailboxes: &targets,
            items: &ITEMS,
            ..LIST
        };
        let mut rows = targets.iter();
        let batch = guard.plan(LIVE, 0, request, |folder| {
            let row = rows.next()?;
            assert_eq!(row.folder, folder);
            Some(acl(*row, &read))
        })?;
        assert_eq!(batch.folders()?.len(), MAX_MAILBOXES);
        assert_eq!(tenant.active.load(Ordering::Acquire), MAX_COST);
        Ok(())
    }

    #[test]
    fn invalid_clock_policy_and_limits_never_probe_or_advance_time() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, MAX_COST)?;
        let guard = tenant.bind_verified(BINDING)?;
        let check = |live, now, request, error| {
            assert_eq!(guard.plan(live, now, request, no_lookup).err(), Some(error));
            assert_eq!(tenant.active.load(Ordering::Acquire), 0);
        };
        check(LIVE, -1, LIST, InvalidTime);
        check(LIVE, LIVE.expires_at, LIST, AccessDenied);
        check(
            Snapshot {
                eligible: false,
                ..LIVE
            },
            10,
            LIST,
            AccessDenied,
        );
        for (max_mailboxes, max_cost, error) in [
            (0, 4, InvalidPolicy),
            (MAX_MAILBOXES + 1, 4, InvalidPolicy),
            (2, 0, InvalidPolicy),
            (2, MAX_COST + 1, InvalidPolicy),
            (usize::MAX, usize::MAX, InvalidPolicy),
            (1, 4, MailboxLimit),
            (2, 3, CostLimit),
        ] {
            check(
                Snapshot {
                    policy: Policy {
                        max_mailboxes,
                        max_cost,
                    },
                    ..LIVE
                },
                99,
                LIST,
                error,
            );
        }
        check(
            LIVE,
            10,
            Request {
                command: Command::Status,
                ..LIST
            },
            MailboxLimit,
        );
        check(
            LIVE,
            10,
            Request {
                mailboxes: &[],
                ..LIST
            },
            MailboxLimit,
        );
        check(
            LIVE,
            10,
            Request {
                mailboxes: &[FIRST; MAX_MAILBOXES + 1],
                ..LIST
            },
            MailboxLimit,
        );
        let read = evaluate(DelegateRole::Reviewer.grant(), "");
        drop(guard.plan(LIVE, 2, STATUS, |_| Some(acl(FIRST, &read)))?);
        check(LIVE, 1, STATUS, InvalidTime);
        Ok(())
    }

    #[test]
    fn invalid_late_targets_block_the_entire_batch_before_lookup() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, MAX_COST)?;
        let guard = tenant.bind_verified(BINDING)?;
        let check = |target: Target<'_>, error| {
            let request = Request {
                mailboxes: &[FIRST, target],
                ..LIST
            };
            assert_eq!(guard.plan(LIVE, 0, request, no_lookup).err(), Some(error));
        };
        let key = SECOND.folder.key;
        for folder in [
            Folder { tenant_id: 9, key },
            Folder {
                key: FolderKey { user_id: 3, ..key },
                ..SECOND.folder
            },
            Folder {
                key: FolderKey {
                    mailbox_id: -1,
                    ..key
                },
                ..SECOND.folder
            },
            Folder {
                key: FolderKey { tag_id: 0, ..key },
                ..SECOND.folder
            },
        ] {
            check(Target { folder, ..SECOND }, AccessDenied);
        }
        check(
            Target {
                folder: FIRST.folder,
                ..SECOND
            },
            InvalidMailbox,
        );
        for name in [
            "",
            " ",
            "inBOX",
            "Inbox",
            "*",
            "a%b",
            "A\tB",
            "a\r\n",
            &"x".repeat(MAX_NAME_BYTES + 1),
        ] {
            check(Target { name, ..SECOND }, InvalidMailbox);
        }
        for ch in [
            '\0',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            check(
                Target {
                    name: &format!("A{ch}B"),
                    ..SECOND
                },
                InvalidMailbox,
            );
        }
        Ok(())
    }

    #[test]
    fn missing_foreign_and_unreadable_acl_rows_deny_the_whole_batch() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4)?;
        let guard = tenant.bind_verified(BINDING)?;
        let read = evaluate(DelegateRole::Reviewer.grant(), "");
        let no_read = evaluate(DelegateRole::Owner.grant(), "-r");
        let no_lookup = evaluate(DelegateRole::Reviewer.grant(), "-l");
        let foreign = Target {
            folder: Folder {
                tenant_id: 9,
                ..SECOND.folder
            },
            ..SECOND
        };
        for denied in [
            None,
            Some(acl(SECOND, &no_read)),
            Some(acl(SECOND, &no_lookup)),
            Some(acl(FIRST, &read)),
            Some(acl(foreign, &read)),
            Some(acl(
                Target {
                    name: "Other",
                    ..SECOND
                },
                &read,
            )),
            Some(Acl {
                generation: Generation(0),
                ..acl(SECOND, &read)
            }),
            Some(Acl {
                generation: Generation(5),
                ..acl(SECOND, &read)
            }),
        ] {
            let mut last = denied;
            let mut calls = Vec::new();
            let result = guard.plan(LIVE, 50, LIST, |folder| {
                calls.push(folder);
                if folder == FIRST.folder {
                    Some(acl(FIRST, &read))
                } else {
                    last.take()
                }
            });
            assert_eq!(calls, [FIRST.folder, SECOND.folder]);
            let denial = result.err();
            assert_eq!(denial, Some(AccessDenied));
            assert_eq!(format!("{denial:?}"), "Some(AccessDenied)");
            assert_eq!(tenant.active.load(Ordering::Acquire), 0);
            assert_eq!(guard.last_now.load(Ordering::Acquire), 0);
        }
        Ok(())
    }

    #[test]
    fn binding_precedes_observation_and_terminal_reason_is_write_once() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 1)?;
        for (revoked, aborted, reason) in [
            (true, false, Revoked),
            (false, true, Aborted),
            (true, true, Revoked),
        ] {
            let guard = tenant.bind_verified(BINDING)?;
            let terminal = Session {
                revoked,
                aborted,
                ..SESSION
            };
            let foreign = [
                Binding {
                    tenant_id: 9,
                    ..BINDING
                },
                Binding {
                    user_id: 9,
                    ..BINDING
                },
                Binding {
                    session_id: 9,
                    ..BINDING
                },
                Binding {
                    generation: Generation(0),
                    ..BINDING
                },
                Binding {
                    generation: Generation(9),
                    ..BINDING
                },
            ];
            for binding in foreign {
                assert_eq!(
                    guard.observe(Session {
                        binding,
                        ..terminal
                    }),
                    Err(AccessDenied)
                );
            }
            guard.observe(SESSION)?;
            let broken = Snapshot {
                session: terminal,
                eligible: false,
                expires_at: 0,
                policy: Policy {
                    max_mailboxes: 0,
                    max_cost: usize::MAX,
                },
            };
            assert_eq!(
                guard.plan(broken, -1, STATUS, no_lookup).err(),
                Some(reason)
            );
            for binding in foreign {
                assert_eq!(
                    guard.observe(Session { binding, ..SESSION }),
                    Err(AccessDenied)
                );
            }
            assert_eq!(
                guard.observe(Session {
                    revoked: !revoked,
                    aborted: !aborted,
                    ..SESSION
                }),
                Err(reason)
            );
            assert_eq!(guard.plan(LIVE, -1, LIST, no_lookup).err(), Some(reason));
            assert_eq!(guard.plan(LIVE, 1, STATUS, no_lookup).err(), Some(reason));
            assert_eq!(tenant.active.load(Ordering::Acquire), 0);
        }
        Ok(())
    }

    #[test]
    fn abort_during_lookup_blocks_later_probes_and_invalidates_prior_admission() -> Result<(), Error>
    {
        let tenant = TenantBudget::new(1, 5)?;
        let guard = tenant.bind_verified(BINDING)?;
        let read = evaluate(DelegateRole::Reviewer.grant(), "");
        let prior = guard.plan(LIVE, 1, STATUS, |_| Some(acl(FIRST, &read)))?;
        let cancelled = guard.plan(LIVE, 2, LIST, |folder| {
            assert_eq!(folder, FIRST.folder);
            assert_eq!(
                guard.observe(Session {
                    aborted: true,
                    ..SESSION
                }),
                Err(Aborted)
            );
            None
        });
        assert_eq!(cancelled.err(), Some(Aborted));
        assert_eq!(prior.folders(), Err(Aborted));
        assert_eq!(prior.items(), Err(Aborted));
        assert_eq!(tenant.active.load(Ordering::Acquire), 1);
        drop(prior);
        assert_eq!(tenant.active.load(Ordering::Acquire), 0);
        Ok(())
    }
}
