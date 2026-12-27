//! Owner-only RFC 8621 §2.5 Mailbox/set preflight. Keep one guard per
//! verified binding and replay committed terminal events before reuse.
//! Supply a complete, current account tree and strictly decoded changes
//! with creation references resolved to fresh positive IDs. Recheck under
//! the writer's lock and apply only the entire validated batch.
//!
//! Names are borrowed only for validation. Neither diagnostics nor retained
//! state contain request data, mailbox names or tree entries.
#![forbid(unsafe_code)]

pub use crate::mailbox_set_acl_guard::{
    Change, Patch, Role, Scope, MAX_CHANGES, MAX_DEPTH, MAX_FOLDERS as MAX_MAILBOXES,
    MAX_NAME_CHARS,
};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{HashMap, HashSet};

// Last Unix second representable by a four-digit JMAP UTCDate.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Report effective holds and revocations independently, even if access,
/// policy or snapshot resolution failed. Unknown access is never writable.
#[derive(Clone, Copy)]
pub struct Status {
    pub legal_hold: bool,
    pub revoked: bool,
    pub writable: bool,
}

/// Inclusive account limits. The synthetic root is at depth zero.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_mailboxes: usize,
    pub max_depth: usize,
}

/// Trusted storage projection. Resolve the six protected roles from metadata,
/// independent of display name. Reject unrecognized roles during decoding.
#[derive(Clone, Copy)]
pub struct Mailbox {
    pub scope: Scope,
    pub id: i64,
    pub parent_id: Option<i64>,
    pub role: Option<Role>,
    pub email_count: u64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
    pub mailboxes: &'a [Mailbox],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub account_id: MailboxId,
    pub changes: &'a [Change<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Revoked,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidMailbox,
    InvalidName,
    ProtectedRole,
    NotEmpty,
    MissingParent,
    Cycle,
    TooDeep,
    TooManyMailboxes,
    TooManyChanges,
    Capacity,
}

struct Admission {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    direct_owner: bool,
}

impl Admission {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account_id != binding.account_id
            || !self.direct_owner
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxSetAclGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl MailboxSetAclGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless, allocation-free delivery of trusted events. A later hold
    /// upgrades revocation. Loss of write access alone can be temporary.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if status.legal_hold {
            self.terminal = Some(Denial::LegalHold);
        } else if status.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !status.writable {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || Admission {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            direct_owner: mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
        })
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        admission: impl FnOnce() -> Admission,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if request.account_id != self.binding.account_id {
            return Err(Denial::Forbidden);
        }
        admission().require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_MAILBOXES).contains(&policy.max_mailboxes)
            || !(1..=MAX_DEPTH).contains(&policy.max_depth)
        {
            return Err(Denial::InvalidPolicy);
        }
        validate(live, request.changes)?;
        self.last_now = now;
        Ok(())
    }
}

fn validate(live: Live<'_>, changes: &[Change<'_>]) -> Result<(), Denial> {
    use Denial::*;
    if changes.len() > MAX_CHANGES {
        return Err(TooManyChanges);
    }
    if live.mailboxes.len() > MAX_MAILBOXES {
        return Err(TooManyMailboxes);
    }
    // The reducer creates before it destroys. Pending deletes grant no credit.
    let creates = changes
        .iter()
        .filter(|c| matches!(c, Change::Create { .. }))
        .count();
    let peak = live
        .mailboxes
        .len()
        .checked_add(creates)
        .ok_or(TooManyMailboxes)?;
    if peak > MAX_MAILBOXES || (creates > 0 && peak > live.policy.max_mailboxes) {
        return Err(TooManyMailboxes);
    }
    let scope = Scope {
        tenant_id: live.binding.tenant_id,
        account_id: live.binding.account_id,
    };
    if live.mailboxes.iter().any(|m| m.scope != scope) {
        return Err(Forbidden);
    }
    let mut tree = HashMap::new();
    tree.try_reserve(peak).map_err(|_| Capacity)?;
    // Only the six distinct stored roles can enter this list.
    let mut roles = Vec::new();
    for &mailbox in live.mailboxes {
        if mailbox.id <= 0 || tree.insert(mailbox.id, mailbox).is_some() {
            return Err(InvalidMailbox);
        }
        if let Some(role) = mailbox.role {
            if roles.contains(&role) {
                return Err(InvalidMailbox);
            }
            roles.try_reserve(1).map_err(|_| Capacity)?;
            roles.push(role);
        }
    }
    // A change must not hide a corrupt source tree.
    let orig_depths = check_tree(&tree, MAX_DEPTH)?;
    let mut touched = HashSet::new();
    touched.try_reserve(changes.len()).map_err(|_| Capacity)?;
    let mut parent_changed = HashSet::new();
    parent_changed
        .try_reserve(changes.len())
        .map_err(|_| Capacity)?;
    for &change in changes {
        let id = match change {
            Change::Create { id, .. } | Change::Update { id, .. } | Change::Destroy { id, .. } => {
                id
            }
        };
        if id <= 0 || !touched.insert(id) {
            return Err(InvalidMailbox);
        }
        match change {
            Change::Create {
                parent_id,
                name,
                role,
                ..
            } => {
                if role.is_some() {
                    return Err(ProtectedRole);
                }
                check_name(name)?;
                let mailbox = Mailbox {
                    scope,
                    id,
                    parent_id,
                    role: None,
                    email_count: 0,
                };
                if tree.insert(id, mailbox).is_some() {
                    return Err(InvalidMailbox);
                }
            }
            Change::Update {
                parent_id,
                name,
                role,
                ..
            } => {
                let mailbox = tree.get_mut(&id).ok_or(InvalidMailbox)?;
                let parent = match parent_id {
                    Patch::Keep => mailbox.parent_id,
                    Patch::Set(value) => value,
                };
                if matches!(role, Patch::Set(value) if value != mailbox.role)
                    || (mailbox.role.is_some() && (name.is_some() || parent != mailbox.parent_id))
                {
                    return Err(ProtectedRole);
                }
                if let Some(name) = name {
                    check_name(name)?;
                }
                if parent != mailbox.parent_id {
                    parent_changed.insert(id);
                }
                mailbox.parent_id = parent;
            }
            Change::Destroy { remove_emails, .. } => {
                let mailbox = tree.remove(&id).ok_or(InvalidMailbox)?;
                if mailbox.role.is_some() {
                    return Err(ProtectedRole);
                }
                if mailbox.email_count != 0 && !remove_emails {
                    return Err(NotEmpty);
                }
            }
        }
    }
    let new_depths = check_tree(&tree, MAX_DEPTH)?;
    for (&id, &new_depth) in &new_depths {
        if new_depth > live.policy.max_depth {
            let blocked = match orig_depths.get(&id) {
                None => true,
                Some(&orig_depth) => {
                    new_depth > orig_depth
                        || (parent_changed.contains(&id) && new_depth >= orig_depth)
                }
            };
            if blocked {
                return Err(TooDeep);
            }
        }
    }
    Ok(())
}

/// Walk every component, including unchanged descendants of moved mailboxes.
/// An unfinished depth identifies a node on the current bounded path.
fn check_tree(tree: &HashMap<i64, Mailbox>, limit: usize) -> Result<HashMap<i64, usize>, Denial> {
    use Denial::*;
    let mut depths: HashMap<i64, Option<usize>> = HashMap::new();
    depths.try_reserve(tree.len()).map_err(|_| Capacity)?;
    let mut path = Vec::new();
    path.try_reserve(limit).map_err(|_| Capacity)?;
    for &start in tree.keys() {
        let mut depth = 0usize;
        let mut current = Some(start);
        while let Some(id) = current {
            if let Some(&cached) = depths.get(&id) {
                depth = cached.ok_or(Cycle)?;
                break;
            }
            if path.len() == limit {
                return Err(TooDeep);
            }
            current = tree.get(&id).ok_or(MissingParent)?.parent_id;
            depths.insert(id, None);
            path.push(id);
        }
        while let Some(id) = path.pop() {
            depth = depth.checked_add(1).ok_or(TooDeep)?;
            if depth > limit {
                return Err(TooDeep);
            }
            *depths.get_mut(&id).ok_or(MissingParent)? = Some(depth);
        }
    }
    let mut resolved = HashMap::new();
    resolved.try_reserve(depths.len()).map_err(|_| Capacity)?;
    for (id, depth) in depths {
        resolved.insert(id, depth.ok_or(Cycle)?);
    }
    Ok(resolved)
}

fn check_name(name: &str) -> Result<(), Denial> {
    if name.len() > MAX_NAME_CHARS * 4
        || name.trim().is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(forbidden_char)
    {
        return Err(Denial::InvalidName);
    }
    Ok(())
}

fn forbidden_char(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, Patch::*, *};

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: MailboxId::new(8).unwrap(),
            user_id: ActorId::new(9).unwrap(),
            generation: Generation(10),
        }
    }

    fn admission() -> Admission {
        let b = binding();
        let user = (b.user_id, b.generation);
        Admission {
            domain_id: Some(b.tenant_id),
            user,
            mailbox_actor: user,
            account_id: b.account_id,
            direct_owner: true,
        }
    }

    fn mailbox(id: i64, parent_id: Option<i64>) -> Mailbox {
        Mailbox {
            scope: Scope {
                tenant_id: binding().tenant_id,
                account_id: binding().account_id,
            },
            id,
            parent_id,
            role: None,
            email_count: 0,
        }
    }

    fn live(mailboxes: &[Mailbox]) -> Live<'_> {
        Live {
            binding: binding(),
            status: Status {
                legal_hold: false,
                revoked: false,
                writable: true,
            },
            policy: Policy {
                tenant_id: binding().tenant_id,
                max_mailboxes: 8,
                max_depth: 3,
            },
            mailboxes,
        }
    }

    fn request<'a>(changes: &'a [Change<'a>]) -> Request<'a> {
        Request {
            account_id: binding().account_id,
            changes,
        }
    }

    fn create(id: i64, parent_id: Option<i64>) -> Change<'static> {
        Change::Create {
            id,
            parent_id,
            name: "Work 📁",
            role: None,
        }
    }

    fn reparent(id: i64, parent: Option<i64>) -> Change<'static> {
        Change::Update {
            id,
            parent_id: Set(parent),
            name: None,
            role: Keep,
        }
    }

    fn rename(id: i64, name: &str) -> Change<'_> {
        Change::Update {
            id,
            parent_id: Keep,
            name: Some(name),
            role: Keep,
        }
    }

    fn destroy(id: i64) -> Change<'static> {
        Change::Destroy {
            id,
            remove_emails: true,
        }
    }

    fn run(live: Live<'_>, changes: &[Change<'_>]) -> Result<(), Denial> {
        MailboxSetAclGuard::new(binding())
            .unwrap()
            .check(live, request(changes), 0, admission)
    }

    #[test]
    fn terminal_evidence_precedes_access_clock_and_policy() {
        for (held, revoked, reason) in [
            (true, false, LegalHold),
            (true, true, LegalHold),
            (false, true, Revoked),
        ] {
            let mut guard = MailboxSetAclGuard::new(binding()).unwrap();
            let mut bad = live(&[]);
            bad.status = Status {
                legal_hold: held,
                revoked,
                writable: false,
            };
            bad.policy.max_depth = 0;
            assert_eq!(
                guard.check(bad, request(&[]), -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.check(live(&[]), request(&[]), i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(binding(), live(&[]).status), Err(reason));
            assert_eq!(guard.last_now, 0);
        }
    }

    #[test]
    fn observation_is_scoped_and_holds_upgrade_revocation() {
        let b = binding();
        let active = live(&[]).status;
        let held = Status {
            legal_hold: true,
            ..active
        };
        let revoked = Status {
            revoked: true,
            ..active
        };
        let mut guard = MailboxSetAclGuard::new(b).unwrap();
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding {
                account_id: MailboxId::new(1).unwrap(),
                ..b
            },
            Binding {
                user_id: ActorId::new(1).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(11),
                ..b
            },
        ] {
            assert_eq!(guard.observe(other, held), Err(BindingMismatch));
        }
        let unavailable = Status {
            writable: false,
            ..active
        };
        assert_eq!(guard.observe(b, unavailable), Err(Forbidden));
        assert_eq!(guard.observe(b, active), Ok(()));
        assert_eq!(guard.observe(b, revoked), Err(Revoked));
        assert_eq!(
            guard.observe(Binding { tenant_id: 1, ..b }, held),
            Err(BindingMismatch)
        );
        assert_eq!(guard.observe(b, unavailable), Err(Revoked));
        assert_eq!(guard.observe(b, held), Err(LegalHold));
        assert_eq!(guard.observe(b, revoked), Err(LegalHold));
    }

    #[test]
    fn rejects_invalid_binding_and_requires_matching_direct_owner_before_tree_lookup() {
        let b = binding();
        for invalid in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
        ] {
            assert_eq!(
                MailboxSetAclGuard::new(invalid).err(),
                Some(BindingMismatch)
            );
        }
        let mut guard = MailboxSetAclGuard::new(b).unwrap();
        let corrupt = [mailbox(0, None)];
        let snapshot = live(&corrupt);
        let other = (ActorId::new(99).unwrap(), b.generation);
        let stale = (b.user_id, Generation(0));
        let account_id = MailboxId::new(99).unwrap();
        let wrong = Request {
            account_id,
            ..request(&[])
        };
        assert_eq!(
            guard.check(snapshot, wrong, 1, || unreachable!()),
            Err(Forbidden)
        );
        for actor in [
            Admission {
                domain_id: None,
                ..admission()
            },
            Admission {
                domain_id: Some(1),
                ..admission()
            },
            Admission {
                user: other,
                mailbox_actor: other,
                ..admission()
            },
            Admission {
                user: stale,
                mailbox_actor: stale,
                ..admission()
            },
            Admission {
                mailbox_actor: other,
                ..admission()
            },
            Admission {
                mailbox_actor: stale,
                ..admission()
            },
            Admission {
                account_id,
                ..admission()
            },
            Admission {
                direct_owner: false,
                ..admission()
            },
        ] {
            assert_eq!(
                guard.check(snapshot, request(&[]), 1, || actor),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn only_success_advances_the_clock() {
        let mut guard = MailboxSetAclGuard::new(binding()).unwrap();
        let changes = [create(1, None)];
        let req = request(&changes);
        let ok = live(&[]);
        assert_eq!(guard.check(ok, req, 2, admission), Ok(()));
        for now in [-1, 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(guard.check(ok, req, now, admission), Err(InvalidClock));
        }
        for (tenant_id, max_mailboxes, max_depth) in [
            (1, 1, 1),
            (7, 0, 1),
            (7, MAX_MAILBOXES + 1, 1),
            (7, 1, 0),
            (7, 1, MAX_DEPTH + 1),
            (7, usize::MAX, usize::MAX),
        ] {
            let policy = Policy {
                tenant_id,
                max_mailboxes,
                max_depth,
            };
            let bad = Live { policy, ..ok };
            assert_eq!(
                guard.check(bad, req, MAX_UNIX_SECONDS, admission),
                Err(InvalidPolicy)
            );
        }
        let invalid = [create(1, Some(1))];
        assert_eq!(
            guard.check(ok, request(&invalid), 99, admission),
            Err(Cycle)
        );
        assert_eq!(guard.last_now, 2);
        assert_eq!(guard.check(ok, req, 2, admission), Ok(()));
        assert_eq!(guard.check(ok, req, MAX_UNIX_SECONDS, admission), Ok(()));
    }

    #[test]
    fn protects_each_stored_role_against_rename_removal_move_and_reassignment() {
        for role in [
            Role::Inbox,
            Role::Sent,
            Role::Drafts,
            Role::Trash,
            Role::Archive,
            Role::Junk,
        ] {
            let rows = [
                Mailbox {
                    role: Some(role),
                    ..mailbox(1, None)
                },
                mailbox(2, None),
            ];
            for change in [
                rename(1, "new"),
                destroy(1),
                reparent(1, Some(2)),
                Change::Update {
                    id: 1,
                    parent_id: Keep,
                    name: None,
                    role: Set(None),
                },
                Change::Update {
                    id: 2,
                    parent_id: Keep,
                    name: None,
                    role: Set(Some(role)),
                },
                Change::Create {
                    id: 3,
                    parent_id: None,
                    name: "new",
                    role: Some(role),
                },
            ] {
                assert_eq!(run(live(&rows), &[change]), Err(ProtectedRole));
            }
            assert_eq!(run(live(&rows), &[rename(2, "Receipts")]), Ok(()));
            let duplicate = Mailbox { id: 2, ..rows[0] };
            assert_eq!(run(live(&[rows[0], duplicate]), &[]), Err(InvalidMailbox));
        }
    }

    #[test]
    fn checks_original_and_projected_trees_including_unchanged_descendants() {
        let rows = [
            mailbox(1, None),
            mailbox(2, Some(1)),
            mailbox(3, None),
            mailbox(4, Some(3)),
        ];
        let snapshot = live(&rows);
        assert_eq!(run(snapshot, &[reparent(1, Some(1))]), Err(Cycle));
        assert_eq!(run(snapshot, &[reparent(1, Some(2))]), Err(Cycle));
        assert_eq!(
            run(snapshot, &[reparent(1, Some(3)), reparent(3, Some(1))]),
            Err(Cycle)
        );
        assert_eq!(
            run(snapshot, &[create(5, Some(6)), create(6, Some(5))]),
            Err(Cycle)
        );
        assert_eq!(run(snapshot, &[reparent(1, Some(4))]), Err(TooDeep));
        assert_eq!(run(snapshot, &[reparent(1, Some(3))]), Ok(()));
        assert_eq!(run(snapshot, &[create(5, Some(99))]), Err(MissingParent));
        assert_eq!(run(snapshot, &[destroy(1)]), Err(MissingParent));
        assert_eq!(run(snapshot, &[reparent(2, None), destroy(1)]), Ok(()));
        assert_eq!(run(live(&[mailbox(1, Some(1))]), &[destroy(1)]), Err(Cycle));
        assert_eq!(
            run(live(&[mailbox(1, Some(2))]), &[create(2, None)]),
            Err(MissingParent)
        );
    }

    #[test]
    fn rejects_mixed_scopes_ambiguous_targets_and_nonempty_destroy() {
        let row = Mailbox {
            email_count: u64::MAX,
            ..mailbox(1, None)
        };
        for scope in [
            Scope {
                tenant_id: 1,
                ..row.scope
            },
            Scope {
                account_id: MailboxId::new(99).unwrap(),
                ..row.scope
            },
        ] {
            assert_eq!(
                run(live(&[Mailbox { scope, ..row }]), &[destroy(1)]),
                Err(Forbidden)
            );
        }
        assert_eq!(run(live(&[row, row]), &[]), Err(InvalidMailbox));
        assert_eq!(run(live(&[mailbox(0, None)]), &[]), Err(InvalidMailbox));
        let rows = [row];
        let snapshot = live(&rows);
        let keep_emails = Change::Destroy {
            id: 1,
            remove_emails: false,
        };
        assert_eq!(run(snapshot, &[keep_emails]), Err(NotEmpty));
        assert_eq!(run(snapshot, &[destroy(1)]), Ok(()));
        for change in [create(1, None), create(0, None), destroy(2), rename(2, "x")] {
            assert_eq!(run(snapshot, &[change]), Err(InvalidMailbox));
        }
        assert_eq!(
            run(snapshot, &[destroy(1), create(1, None)]),
            Err(InvalidMailbox)
        );
    }

    #[test]
    fn limits_are_inclusive_and_destroys_cannot_fund_creates() {
        let mut snapshot = live(&[]);
        snapshot.policy.max_mailboxes = 2;
        snapshot.policy.max_depth = 2;
        let pair = [create(1, None), create(2, Some(1))];
        assert_eq!(run(snapshot, &pair), Ok(()));
        let rows = [mailbox(3, None)];
        snapshot.mailboxes = &rows;
        assert_eq!(
            run(snapshot, &[destroy(3), pair[0], pair[1]]),
            Err(TooManyMailboxes)
        );
        assert_eq!(
            run(snapshot, &[create(1, None); MAX_CHANGES + 1]),
            Err(TooManyChanges)
        );

        let rows: Vec<_> = (1..=MAX_MAILBOXES as i64)
            .map(|id| mailbox(id, (id > 1 && id <= MAX_DEPTH as i64).then_some(id - 1)))
            .collect();
        let mut full = live(&rows);
        full.policy.max_mailboxes = MAX_MAILBOXES;
        full.policy.max_depth = MAX_DEPTH;
        let updates: Vec<_> = (1..=MAX_CHANGES as i64)
            .map(|id| rename(id, "Work"))
            .collect();
        assert_eq!(run(full, &updates), Ok(()));
        assert_eq!(run(full, &[create(i64::MAX, None)]), Err(TooManyMailboxes));
        assert_eq!(
            run(
                full,
                &[reparent(MAX_MAILBOXES as i64, Some(MAX_DEPTH as i64))]
            ),
            Err(TooDeep)
        );
    }

    #[test]
    fn names_are_bounded_single_line_and_errors_are_redacted() {
        let rows = [mailbox(1, None)];
        let snapshot = live(&rows);
        let invalid = "\0\t\n\r\u{c}\u{1f}\u{7f}\u{85}\u{9f}\u{a0}\u{ad}\u{34f}\u{61c}\u{115f}\
                       \u{1160}\u{180e}\u{2003}\u{200b}\u{2028}\u{202e}\u{2066}\u{3000}\u{3164}\
                       \u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0001}\u{e0100}\u{e01ef}";
        for c in invalid.chars() {
            let name = format!("private{c}name");
            let new = Change::Create {
                id: 2,
                parent_id: None,
                name: &name,
                role: None,
            };
            for change in [new, rename(1, &name)] {
                let result = run(snapshot, &[change]);
                assert_eq!(result, Err(InvalidName));
                assert_eq!(format!("{result:?}"), "Err(InvalidName)");
            }
        }
        assert_eq!(check_name(""), Err(InvalidName));
        assert_eq!(check_name("  "), Err(InvalidName));
        assert_eq!(check_name(&"📁".repeat(MAX_NAME_CHARS)), Ok(()));
        assert_eq!(
            check_name(&"📁".repeat(MAX_NAME_CHARS + 1)),
            Err(InvalidName)
        );
        assert_eq!(
            check_name(&"a".repeat(MAX_NAME_CHARS + 1)),
            Err(InvalidName)
        );
    }

    #[test]
    fn tightened_limits_still_allow_cleanup_and_depth_reduction() {
        let rows = [mailbox(1, None), mailbox(2, Some(1)), mailbox(3, Some(2))];
        let mut tight = live(&rows);
        tight.policy.max_mailboxes = 2;
        tight.policy.max_depth = 2;
        let destroy = Change::Destroy {
            id: 3,
            remove_emails: false,
        };
        assert_eq!(run(tight, &[destroy]), Ok(()));
        assert_eq!(run(tight, &[create(4, None)]), Err(TooManyMailboxes));
        let mut depth_tight = live(&rows);
        depth_tight.policy.max_mailboxes = 4;
        depth_tight.policy.max_depth = 2;
        assert_eq!(run(depth_tight, &[reparent(3, Some(1))]), Ok(()));
        assert_eq!(run(depth_tight, &[create(4, Some(3))]), Err(TooDeep));
        assert_eq!(run(depth_tight, &[reparent(2, Some(1))]), Ok(()));
    }
}
