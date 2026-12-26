//! Read-only preflight for one Mailbox/set batch. Use fresh principals from
//! the same admission and a complete account snapshot. Recheck under the
//! writer's lock and apply only the entire validated batch. No names are
//! needed from storage, retained in the projection or returned in errors.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
pub use setjoin_http_wire::eas_folder_sync::{MAX_DEPTH, MAX_FOLDERS};
use std::collections::{HashMap, HashSet};

/// Session discovery's maxObjectsInSet.
pub const MAX_CHANGES: usize = 128;
pub const MAX_NAME_CHARS: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub account_id: MailboxId,
}

/// Inclusive limits per account. Top-level folders count as depth one.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_folders: usize,
    pub max_depth: usize,
}

/// Resolve from stored role metadata, never from the display name.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Role {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Archive,
    Junk,
}

#[derive(Clone, Copy)]
pub struct Folder {
    pub scope: Scope,
    pub id: i64,
    pub parent_id: Option<i64>,
    pub role: Option<Role>,
    /// Effective protection, including account and item holds.
    pub legal_hold: bool,
    pub email_count: u64,
}

pub struct Snapshot<'a> {
    pub scope: Scope,
    pub policy: Policy,
    pub folders: &'a [Folder],
}

/// Distinguish an omitted property from an explicit null.
#[derive(Clone, Copy)]
pub enum Patch<T> {
    Keep,
    Set(Option<T>),
}

/// Resolve creation references to fresh positive IDs within this account.
/// Reject unknown roles during decoding. Never map them to an absent role.
#[derive(Clone, Copy)]
pub enum Change<'a> {
    Create {
        id: i64,
        parent_id: Option<i64>,
        name: &'a str,
        role: Option<Role>,
    },
    Update {
        id: i64,
        parent_id: Patch<i64>,
        name: Option<&'a str>,
        role: Patch<Role>,
    },
    Destroy {
        id: i64,
        remove_emails: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidFolder,
    InvalidName,
    ProtectedRole,
    LegalHold,
    NotEmpty,
    MissingParent,
    Cycle,
    TooDeep,
    TooManyFolders,
    TooManyChanges,
    Capacity,
}

struct Admission {
    tenant_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Admission {
    fn require_direct_user(&self, target: Scope, now: i64) -> Result<(), Denial> {
        if now < 0
            || target.tenant_id <= 0
            || self.tenant_id != Some(target.tenant_id)
            || self.account_id != target.account_id
            || self.user.1 == Generation(0)
            || self.user != self.mailbox_actor
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Pass None on incomplete, stale or ambiguous reads, including unknown
/// hold or message counts. Only owner or full_access grants allow mutation.
pub fn evaluate(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    target: Scope,
    live: Option<&Snapshot<'_>>,
    changes: &[Change<'_>],
    now: i64,
) -> Result<(), Denial> {
    let admission = Admission {
        tenant_id: user.domain_id(),
        user: (user.user(), user.generation()),
        mailbox_actor: (mailbox.actor(), mailbox.generation()),
        account_id: mailbox.mailbox(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
        agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
    };
    check(
        &admission,
        || mailbox.require_mutate().is_ok(),
        target,
        live,
        changes,
        now,
    )
}

fn check(
    admission: &Admission,
    may_write: impl FnOnce() -> bool,
    target: Scope,
    live: Option<&Snapshot<'_>>,
    changes: &[Change<'_>],
    now: i64,
) -> Result<(), Denial> {
    use Denial::*;
    admission.require_direct_user(target, now)?;
    if !may_write() {
        return Err(Forbidden);
    }
    let live = live.ok_or(Forbidden)?;
    let policy = live.policy;
    if live.scope != target || policy.tenant_id != target.tenant_id {
        return Err(Forbidden);
    }
    if live.folders.len() > MAX_FOLDERS {
        return Err(TooManyFolders);
    }
    if live.folders.iter().any(|folder| folder.scope != target) {
        return Err(Forbidden);
    }
    if changes.len() > MAX_CHANGES {
        return Err(TooManyChanges);
    }

    let mut folders = HashMap::new();
    folders
        .try_reserve(live.folders.len())
        .map_err(|_| Capacity)?;
    for &folder in live.folders {
        if folder.id <= 0 || folders.insert(folder.id, folder).is_some() {
            return Err(InvalidFolder);
        }
    }
    check_destroys(&folders, changes)?;
    if !(1..=MAX_FOLDERS).contains(&policy.max_folders)
        || !(1..=MAX_DEPTH).contains(&policy.max_depth)
    {
        return Err(InvalidPolicy);
    }
    check_tree(&folders, MAX_DEPTH)?;
    project(target, &mut folders, changes, policy.max_folders)?;
    check_tree(&folders, policy.max_depth)
}

/// Consult original evidence for every destroy, independent of patch
/// order. A request to remove messages can never override a hold.
fn check_destroys(folders: &HashMap<i64, Folder>, changes: &[Change<'_>]) -> Result<(), Denial> {
    use Denial::*;
    let mut nonempty = false;
    let mut protected = false;
    let mut missing = false;
    for change in changes {
        if let Change::Destroy { id, remove_emails } = *change {
            let Some(folder) = folders.get(&id) else {
                missing = true;
                continue;
            };
            if folder.legal_hold {
                return Err(LegalHold);
            }
            nonempty |= folder.email_count != 0 && !remove_emails;
            protected |= folder.role.is_some();
        }
    }
    if nonempty {
        return Err(NotEmpty);
    }
    if protected {
        return Err(ProtectedRole);
    }
    if missing {
        return Err(InvalidFolder);
    }
    Ok(())
}

fn project(
    target: Scope,
    folders: &mut HashMap<i64, Folder>,
    changes: &[Change<'_>],
    max_folders: usize,
) -> Result<(), Denial> {
    use Denial::*;
    // Creates precede destroys in the reducer. Do not borrow space from
    // pending deletes or let them mask duplicate targets.
    let creates = changes
        .iter()
        .filter(|c| matches!(c, Change::Create { .. }))
        .count();
    let peak = folders.len().checked_add(creates).ok_or(TooManyFolders)?;
    if peak > max_folders {
        return Err(TooManyFolders);
    }
    folders.try_reserve(creates).map_err(|_| Capacity)?;
    let mut touched = HashSet::new();
    touched.try_reserve(changes.len()).map_err(|_| Capacity)?;
    for &change in changes {
        let id = match change {
            Change::Create { id, .. } | Change::Update { id, .. } | Change::Destroy { id, .. } => {
                id
            }
        };
        if id <= 0 || !touched.insert(id) {
            return Err(InvalidFolder);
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
                let folder = Folder {
                    scope: target,
                    id,
                    parent_id,
                    role: None,
                    legal_hold: false,
                    email_count: 0,
                };
                if folders.insert(id, folder).is_some() {
                    return Err(InvalidFolder);
                }
            }
            Change::Update {
                parent_id,
                name,
                role,
                ..
            } => {
                let folder = folders.get_mut(&id).ok_or(InvalidFolder)?;
                if matches!(role, Patch::Set(value) if value != folder.role) {
                    return Err(ProtectedRole);
                }
                if let Patch::Set(parent) = parent_id {
                    if folder.role.is_some() && parent != folder.parent_id {
                        return Err(ProtectedRole);
                    }
                    folder.parent_id = parent;
                }
                if let Some(name) = name {
                    check_name(name)?;
                }
            }
            Change::Destroy { .. } => {
                folders.remove(&id).ok_or(InvalidFolder)?;
            }
        }
    }
    Ok(())
}

/// Walk every component iteratively. None marks the current path. A cached
/// depth includes the node itself, so a move also charges every descendant.
fn check_tree(folders: &HashMap<i64, Folder>, limit: usize) -> Result<(), Denial> {
    use Denial::*;
    let mut depths: HashMap<i64, Option<usize>> = HashMap::new();
    depths.try_reserve(folders.len()).map_err(|_| Capacity)?;
    let mut path = Vec::new();
    path.try_reserve(folders.len()).map_err(|_| Capacity)?;
    for &start in folders.keys() {
        let mut parent = Some(start);
        let mut depth = 0usize;
        while let Some(id) = parent {
            if let Some(cached) = depths.get(&id) {
                depth = (*cached).ok_or(Cycle)?;
                break;
            }
            parent = folders.get(&id).ok_or(MissingParent)?.parent_id;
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
    Ok(())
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
    use super::*;
    use Denial::*;
    use Patch::{Keep, Set};

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
        }
    }

    fn admission() -> Admission {
        let user = (ActorId::new(3).unwrap(), Generation(4));
        Admission {
            tenant_id: Some(scope().tenant_id),
            user,
            mailbox_actor: user,
            account_id: scope().account_id,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn folder(id: i64, parent_id: Option<i64>) -> Folder {
        Folder {
            scope: scope(),
            id,
            parent_id,
            role: None,
            legal_hold: false,
            email_count: 0,
        }
    }

    fn snapshot(folders: &[Folder]) -> Snapshot<'_> {
        Snapshot {
            scope: scope(),
            policy: Policy {
                tenant_id: scope().tenant_id,
                max_depth: 3,
                max_folders: 5,
            },
            folders,
        }
    }

    fn validate(live: &Snapshot<'_>, changes: &[Change<'_>]) -> Result<(), Denial> {
        check(&admission(), || true, scope(), Some(live), changes, 0)
    }

    fn create(id: i64, parent_id: Option<i64>) -> Change<'static> {
        Change::Create {
            id,
            parent_id,
            name: "收件箱",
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

    fn destroy(id: i64, remove_emails: bool) -> Change<'static> {
        Change::Destroy { id, remove_emails }
    }

    #[test]
    fn rejects_ineligible_or_mismatched_principals_before_acl_lookup() {
        let zero = (admission().user.0, Generation(0));
        let other = ActorId::new(8).unwrap();
        for actor in [
            Admission {
                guest: true,
                ..admission()
            },
            Admission {
                impersonated: true,
                ..admission()
            },
            Admission {
                agent: true,
                ..admission()
            },
            Admission {
                user: zero,
                mailbox_actor: zero,
                ..admission()
            },
            Admission {
                mailbox_actor: (other, Generation(4)),
                ..admission()
            },
            Admission {
                mailbox_actor: (zero.0, Generation(5)),
                ..admission()
            },
            Admission {
                tenant_id: None,
                ..admission()
            },
            Admission {
                tenant_id: Some(2),
                ..admission()
            },
            Admission {
                account_id: MailboxId::new(7).unwrap(),
                ..admission()
            },
        ] {
            assert_eq!(
                check(&actor, || unreachable!(), scope(), None, &[], 0),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(&admission(), || unreachable!(), scope(), None, &[], -1),
            Err(Forbidden)
        );
        let invalid = Scope {
            tenant_id: 0,
            ..scope()
        };
        let actor = Admission {
            tenant_id: Some(0),
            ..admission()
        };
        assert_eq!(
            check(&actor, || unreachable!(), invalid, None, &[], 0),
            Err(Forbidden)
        );
    }

    #[test]
    fn write_and_scope_precede_state_and_policy_diagnostics() {
        let held = Folder {
            legal_hold: true,
            ..folder(1, None)
        };
        let rows = [held];
        let mut live = snapshot(&rows);
        live.policy.max_depth = 0;
        let request = [destroy(1, true)];
        assert_eq!(
            check(&admission(), || false, scope(), Some(&live), &request, 0),
            Err(Forbidden)
        );
        assert_eq!(
            check(&admission(), || true, scope(), None, &request, 0),
            Err(Forbidden)
        );
        for foreign in [
            Scope {
                tenant_id: 2,
                ..scope()
            },
            Scope {
                account_id: MailboxId::new(9).unwrap(),
                ..scope()
            },
        ] {
            live.scope = foreign;
            assert_eq!(validate(&live, &request), Err(Forbidden));
            live.scope = scope();
            let mixed = [
                held,
                Folder {
                    scope: foreign,
                    ..folder(2, None)
                },
            ];
            assert_eq!(validate(&snapshot(&mixed), &request), Err(Forbidden));
        }
        live.policy.tenant_id = 2;
        assert_eq!(validate(&live, &request), Err(Forbidden));
    }

    #[test]
    fn preservation_precedes_policy_and_cannot_be_overridden_by_remove_emails() {
        let rows = [
            Folder {
                email_count: u64::MAX,
                ..folder(1, None)
            },
            Folder {
                legal_hold: true,
                ..folder(2, None)
            },
            Folder {
                legal_hold: true,
                email_count: 1,
                role: Some(Role::Inbox),
                ..folder(3, None)
            },
        ];
        let mut live = snapshot(&rows);
        for depth in [0, MAX_DEPTH + 1, 1] {
            live.policy.max_depth = depth;
            assert_eq!(validate(&live, &[destroy(1, false)]), Err(NotEmpty));
            for remove in [false, true] {
                assert_eq!(validate(&live, &[destroy(3, remove)]), Err(LegalHold));
                assert_eq!(
                    validate(&live, &[destroy(99, true), destroy(3, remove)]),
                    Err(LegalHold)
                );
                assert_eq!(
                    validate(&live, &[destroy(1, false), destroy(2, remove)]),
                    Err(LegalHold)
                );
            }
        }
        assert_eq!(validate(&live, &[destroy(1, true)]), Ok(()));
        assert_eq!(
            validate(&snapshot(&[folder(1, None)]), &[destroy(1, false)]),
            Ok(())
        );
    }

    #[test]
    fn system_roles_cannot_be_destroyed_moved_cleared_or_assigned() {
        for role in [
            Role::Inbox,
            Role::Sent,
            Role::Drafts,
            Role::Trash,
            Role::Archive,
            Role::Junk,
        ] {
            let rows = [
                Folder {
                    role: Some(role),
                    ..folder(1, None)
                },
                folder(2, None),
            ];
            let live = snapshot(&rows);
            for change in [
                destroy(1, true),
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
                assert_eq!(validate(&live, &[change]), Err(ProtectedRole));
            }
            let rename = Change::Update {
                id: 1,
                parent_id: Set(None),
                name: Some("renamed"),
                role: Keep,
            };
            assert_eq!(validate(&live, &[rename]), Ok(()));
        }
    }

    #[test]
    fn validates_whole_projected_forest_including_unchanged_descendants() {
        let rows = [
            folder(1, None),
            folder(2, Some(1)),
            folder(3, None),
            folder(4, Some(3)),
        ];
        let live = snapshot(&rows);
        assert_eq!(validate(&live, &[reparent(1, Some(1))]), Err(Cycle));
        assert_eq!(validate(&live, &[reparent(1, Some(2))]), Err(Cycle));
        assert_eq!(
            validate(&live, &[reparent(1, Some(4)), reparent(3, Some(2))]),
            Err(Cycle)
        );
        assert_eq!(validate(&live, &[reparent(1, Some(4))]), Err(TooDeep));
        assert_eq!(validate(&live, &[reparent(1, Some(3))]), Ok(()));
        assert_eq!(validate(&live, &[destroy(1, false)]), Err(MissingParent));
        assert_eq!(
            validate(&live, &[reparent(2, None), destroy(1, false)]),
            Ok(())
        );
        assert_eq!(validate(&live, &[create(5, Some(99))]), Err(MissingParent));
        assert_eq!(validate(&live, &[create(5, Some(2))]), Ok(()));
        assert_eq!(
            validate(&snapshot(&[]), &[create(1, Some(2)), create(2, Some(1))]),
            Err(Cycle)
        );
    }

    #[test]
    fn rejects_corrupt_snapshots_and_conflicting_targets() {
        let row = folder(1, None);
        assert_eq!(validate(&snapshot(&[row, row]), &[]), Err(InvalidFolder));
        assert_eq!(
            validate(&snapshot(&[folder(0, None)]), &[]),
            Err(InvalidFolder)
        );
        let cycle = [row, folder(2, Some(3)), folder(3, Some(2))];
        assert_eq!(validate(&snapshot(&cycle), &[destroy(2, true)]), Err(Cycle));
        let orphan = [folder(2, Some(1))];
        assert_eq!(
            validate(&snapshot(&orphan), &[create(1, None)]),
            Err(MissingParent)
        );
        let rows = [row];
        let live = snapshot(&rows);
        for change in [
            create(1, None),
            create(0, None),
            destroy(2, true),
            reparent(9, None),
        ] {
            assert_eq!(validate(&live, &[change]), Err(InvalidFolder));
        }
        assert_eq!(
            validate(&live, &[destroy(1, true), create(1, None)]),
            Err(InvalidFolder)
        );
        assert_eq!(
            validate(&live, &[create(2, None); MAX_CHANGES + 1]),
            Err(TooManyChanges)
        );
    }

    #[test]
    fn enforces_policy_without_clamping_or_crediting_pending_deletes() {
        let rows = [folder(1, None)];
        let mut live = snapshot(&rows);
        for (count, depth) in [(0, 1), (1, 0), (MAX_FOLDERS + 1, 1), (1, MAX_DEPTH + 1)] {
            live.policy.max_folders = count;
            live.policy.max_depth = depth;
            assert_eq!(validate(&live, &[destroy(1, false)]), Err(InvalidPolicy));
        }
        live.policy.max_folders = 2;
        live.policy.max_depth = 1;
        assert_eq!(validate(&live, &[create(2, None)]), Ok(()));
        assert_eq!(validate(&live, &[create(2, Some(1))]), Err(TooDeep));
        let changes = [create(2, None), destroy(1, false), create(3, None)];
        assert_eq!(validate(&live, &changes), Err(TooManyFolders));
    }

    #[test]
    fn hard_limits_are_inclusive() {
        let mut rows = Vec::new();
        for id in 1..=MAX_FOLDERS {
            let parent = (id > 1 && id <= MAX_DEPTH).then_some(id as i64 - 1);
            rows.push(folder(id as i64, parent));
        }
        let mut live = snapshot(&rows);
        live.policy.max_depth = MAX_DEPTH;
        live.policy.max_folders = MAX_FOLDERS;
        assert_eq!(validate(&live, &[]), Ok(()));
        let updates: Vec<_> = (1..=MAX_CHANGES)
            .map(|id| reparent(id as i64, None))
            .collect();
        assert_eq!(validate(&live, &updates), Ok(()));
        assert_eq!(
            validate(
                &live,
                &[reparent(MAX_FOLDERS as i64, Some(MAX_DEPTH as i64))]
            ),
            Err(TooDeep)
        );
        rows.push(folder(i64::MAX, None));
        assert_eq!(validate(&snapshot(&rows), &[]), Err(TooManyFolders));
    }

    #[test]
    fn names_are_bounded_single_line_and_never_echoed() {
        let rows = [folder(1, None)];
        let live = snapshot(&rows);
        let bad = "\0\t\r\n\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{200b}\u{2028}\
                   \u{202e}\u{2066}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0100}\u{e0fff}";
        for c in bad.chars() {
            let name = format!("private{c}folder");
            for change in [
                Change::Create {
                    id: 2,
                    parent_id: None,
                    role: None,
                    name: &name,
                },
                Change::Update {
                    id: 1,
                    parent_id: Keep,
                    role: Keep,
                    name: Some(&name),
                },
            ] {
                let result = validate(&live, &[change]);
                assert_eq!(result, Err(InvalidName));
                assert_eq!(format!("{result:?}"), "Err(InvalidName)");
            }
        }
        assert_eq!(check_name("   "), Err(InvalidName));
        assert_eq!(check_name(&"文".repeat(MAX_NAME_CHARS)), Ok(()));
        assert_eq!(
            check_name(&"x".repeat(MAX_NAME_CHARS + 1)),
            Err(InvalidName)
        );
        assert_eq!(
            check_name(&"📁".repeat(MAX_NAME_CHARS + 1)),
            Err(InvalidName)
        );
    }
}
