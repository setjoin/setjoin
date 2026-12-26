//! SELECT and EXAMINE admission for a resolved folder. Share one TenantBudget
//! across all listeners for each tenant. Drop the previous Selection before
//! attempting either command, even when parsing or resolution could fail.
//! Install a new selection only after the snapshot transaction commits.
//! Drop it on CLOSE, UNSELECT, revocation or disconnect.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::{evaluate, EffectiveRights};
use crate::connection_budget::MAX_CONNECTIONS;
use crate::namespace_acl_guard::{Guard as NamespaceGuard, Mailbox, Namespace};
use crate::notify_event_guard::Folder;
use crate::qresync_plan::Checkpoint;
use crate::shared_namespace::Permission;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Select,
    Examine,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_per_user: usize,
    pub max_per_tenant: usize,
}

/// Exact command target resolved under the authenticated principal.
#[derive(Clone, Copy)]
pub struct Target {
    pub folder: Folder,
    pub namespace: Namespace,
}

/// Resolve the decoded path, ownership, ACL, policy and checkpoint together.
pub struct Snapshot<'a> {
    pub mailbox: Mailbox<'a>,
    pub selectable: bool,
    pub read_only: bool,
    pub checkpoint: Checkpoint,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidPolicy,
    AccessDenied,
    InvalidUidValidity,
    InvalidModSeq,
    ReadOnly,
    UserLimit,
    TenantLimit,
    Capacity,
}

// Only these rights modify messages in the selected folder. In particular,
// the ability to insert into a destination does not authorize STORE.
const WRITES: [Permission; 4] = [
    Permission::SetSeen,
    Permission::WriteFlags,
    Permission::SetDeleted,
    Permission::Expunge,
];

impl Snapshot<'_> {
    fn authorize(
        &self,
        session: &NamespaceGuard<'_>,
        target: Target,
    ) -> Result<EffectiveRights, Error> {
        // lookup checks effective 'l', the recipient, exact ACL key, owner
        // and configured namespace roots. Hide all lookup failures alike.
        if self.mailbox.folder != target.folder
            || !self.selectable
            || session.lookup(&self.mailbox) != Ok(target.namespace)
        {
            return Err(Error::AccessDenied);
        }
        let acl = self.mailbox.acl.as_ref().ok_or(Error::AccessDenied)?;
        let rights = evaluate(acl.grant, acl.negative_rights);
        if !rights.allows(Permission::Read) {
            return Err(Error::AccessDenied);
        }
        if self.checkpoint.uid_validity == 0 {
            return Err(Error::InvalidUidValidity);
        }
        if !(1..=i64::MAX as u64).contains(&self.checkpoint.highest_modseq) {
            return Err(Error::InvalidModSeq);
        }
        Ok(rights)
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    users: HashMap<i64, usize>,
}

/// Each tenant has an independent lock and at most max_per_tenant user
/// entries. Clones share both limits, including repeated opens of one folder.
#[derive(Clone)]
pub struct TenantBudget {
    tenant_id: i64,
    policy: Policy,
    counts: Arc<Mutex<Counts>>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if !(1..=MAX_CONNECTIONS).contains(&policy.max_per_tenant)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_user)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            counts: Arc::default(),
        })
    }

    pub fn open(
        &self,
        session: &NamespaceGuard<'_>,
        command: Command,
        target: Target,
        snapshot: &Snapshot<'_>,
    ) -> Result<Selection, Error> {
        if target.folder.tenant_id != self.tenant_id {
            return Err(Error::AccessDenied);
        }
        let rights = snapshot.authorize(session, target)?;
        let read_only = command == Command::Examine
            || snapshot.read_only
            || !WRITES.iter().any(|&right| rights.allows(right));

        let user = target.folder.key.user_id;
        let mut counts = self.counts.lock().map_err(|_| Error::Capacity)?;
        let current = counts.users.get(&user).copied().unwrap_or(0);
        if current >= self.policy.max_per_user {
            return Err(Error::UserLimit);
        }
        if counts.total >= self.policy.max_per_tenant {
            return Err(Error::TenantLimit);
        }
        let next = current.checked_add(1).ok_or(Error::Capacity)?;
        let total = counts.total.checked_add(1).ok_or(Error::Capacity)?;
        if current == 0 {
            counts.users.try_reserve(1).map_err(|_| Error::Capacity)?;
        }
        counts.users.insert(user, next);
        counts.total = total;
        Ok(Selection {
            counts: Arc::clone(&self.counts),
            target,
            checkpoint: snapshot.checkpoint,
            read_only,
        })
    }
}

/// One non-cloneable slot. No mailbox names or grants survive admission.
#[must_use = "dropping the selection releases both slots"]
pub struct Selection {
    counts: Arc<Mutex<Counts>>,
    target: Target,
    checkpoint: Checkpoint,
    read_only: bool,
}

impl Selection {
    pub fn folder(&self) -> Folder {
        self.target.folder
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Check each required message right against a fresh snapshot under the
    /// write transaction's locks. A read-only selection cannot be upgraded.
    pub fn require_write(
        &self,
        session: &NamespaceGuard<'_>,
        current: &Snapshot<'_>,
        permission: Permission,
    ) -> Result<(), Error> {
        let rights = current.authorize(session, self.target)?;
        if self.read_only || current.read_only {
            return Err(Error::ReadOnly);
        }
        if !WRITES.contains(&permission) || !rights.allows(permission) {
            return Err(Error::AccessDenied);
        }
        if current.checkpoint.uid_validity != self.checkpoint.uid_validity {
            return Err(Error::InvalidUidValidity);
        }
        if current.checkpoint.highest_modseq < self.checkpoint.highest_modseq {
            return Err(Error::InvalidModSeq);
        }
        Ok(())
    }
}

impl Drop for Selection {
    fn drop(&mut self) {
        // A poisoned budget already denies further admissions.
        let Ok(mut counts) = self.counts.lock() else {
            return;
        };
        let user = self.target.folder.key.user_id;
        let Some(total) = counts.total.checked_sub(1) else {
            return;
        };
        let Some(remaining) = counts.users.get(&user).and_then(|n| n.checked_sub(1)) else {
            return;
        };
        if remaining == 0 {
            counts.users.remove(&user);
        } else {
            counts.users.insert(user, remaining);
        }
        counts.total = total;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::DelegateRole;
    use crate::idle_notify::FolderKey;
    use crate::namespace_acl_guard::Prefixes;
    use crate::notify_event_guard::Acl;
    use crate::shared_namespace::{Grant, Permission::*};

    const POLICY: Policy = Policy {
        max_per_user: 1,
        max_per_tenant: 2,
    };
    const TARGET: Target = Target {
        folder: Folder {
            tenant_id: 1,
            key: FolderKey {
                user_id: 2,
                mailbox_id: 3,
                tag_id: 4,
            },
        },
        namespace: Namespace::Personal,
    };

    fn session(folder: Folder) -> NamespaceGuard<'static> {
        NamespaceGuard::new(
            folder.tenant_id,
            folder.key.user_id,
            '/',
            Prefixes::default(),
        )
        .unwrap()
    }

    fn snapshot(folder: Folder) -> Snapshot<'static> {
        Snapshot {
            mailbox: Mailbox {
                folder,
                owner_user_id: Some(folder.key.user_id),
                path: "INBOX",
                acl: Some(Acl {
                    folder,
                    grant: DelegateRole::Owner.grant(),
                    negative_rights: "",
                }),
            },
            selectable: true,
            read_only: false,
            checkpoint: Checkpoint {
                uid_validity: 7,
                highest_modseq: 9,
            },
        }
    }

    fn open(budget: &TenantBudget, target: Target) -> Result<Selection, Error> {
        budget.open(
            &session(target.folder),
            Command::Select,
            target,
            &snapshot(target.folder),
        )
    }

    #[test]
    fn both_rights_must_survive_before_disclosing_checkpoint_errors() -> Result<(), Error> {
        let budget = TenantBudget::new(1, POLICY)?;
        let session = session(TARGET.folder);
        let mut row = snapshot(TARGET.folder);
        row.checkpoint.uid_validity = 0;
        for (grant, negative) in [
            (Grant::Revoked, ""),
            (Grant::Active(&[Lookup, Administer, WriteFlags]), ""),
            (Grant::Active(&[Read]), ""),
            (DelegateRole::Owner.grant(), "-l"),
            (DelegateRole::Owner.grant(), "-r"),
            (DelegateRole::Owner.grant(), "-?"),
            (
                Grant::Active(&[
                    Lookup, Read, Read, Read, Read, Read, Read, Read, Read, Read, Read, Read,
                ]),
                "",
            ),
        ] {
            row.mailbox.acl = Some(Acl {
                folder: TARGET.folder,
                grant,
                negative_rights: negative,
            });
            for cmd in [Command::Select, Command::Examine] {
                assert_eq!(
                    budget.open(&session, cmd, TARGET, &row).err(),
                    Some(Error::AccessDenied)
                );
            }
        }
        row.mailbox.acl = None;
        assert_eq!(
            budget.open(&session, Command::Select, TARGET, &row).err(),
            Some(Error::AccessDenied)
        );
        drop(open(&budget, TARGET)?);
        Ok(())
    }

    #[test]
    fn binds_authenticated_scope_acl_and_namespace_to_one_folder() -> Result<(), Error> {
        let budget = TenantBudget::new(1, POLICY)?;
        let session = session(TARGET.folder);
        let select =
            |target, row: &Snapshot<'_>| budget.open(&session, Command::Select, target, row);
        let mut row = snapshot(TARGET.folder);
        for change in [
            |f: &mut Folder| f.tenant_id = 5,
            |f: &mut Folder| f.key.user_id = 5,
            |f: &mut Folder| f.key.mailbox_id = 5,
            |f: &mut Folder| f.key.tag_id = 5,
            |f: &mut Folder| f.key.tag_id = 0,
        ] {
            let mut other = TARGET;
            change(&mut other.folder);
            assert_eq!(select(other, &row).err(), Some(Error::AccessDenied));
            row.mailbox.acl.as_mut().unwrap().folder = other.folder;
            assert_eq!(select(TARGET, &row).err(), Some(Error::AccessDenied));
            row.mailbox.acl.as_mut().unwrap().folder = TARGET.folder;
        }
        let wrong_user = NamespaceGuard::new(1, 8, '/', Prefixes::default()).unwrap();
        assert_eq!(
            budget
                .open(&wrong_user, Command::Select, TARGET, &row)
                .err(),
            Some(Error::AccessDenied)
        );
        row.selectable = false;
        assert_eq!(select(TARGET, &row).err(), Some(Error::AccessDenied));
        row.selectable = true;
        for path in [
            "Shared/Team",
            "shared.Team",
            "A\u{034f}B",
            "A\rB",
            "A\u{e0020}B",
        ] {
            row.mailbox.path = path;
            assert_eq!(select(TARGET, &row).err(), Some(Error::AccessDenied));
        }
        for (owner, path, namespace) in [
            (None, "Shared/Team", Namespace::Shared),
            (Some(5), "Other Users/Team", Namespace::OtherUsers),
        ] {
            row.mailbox.owner_user_id = owner;
            row.mailbox.path = path;
            assert_eq!(select(TARGET, &row).err(), Some(Error::AccessDenied));
            drop(select(
                Target {
                    namespace,
                    ..TARGET
                },
                &row,
            )?);
        }
        Ok(())
    }

    #[test]
    fn validates_checkpoint_before_reserving_and_accepts_signed_maximum() -> Result<(), Error> {
        let budget = TenantBudget::new(1, POLICY)?;
        let session = session(TARGET.folder);
        let mut row = snapshot(TARGET.folder);
        for (uid_validity, highest_modseq, expected) in [
            (0, 1, Error::InvalidUidValidity),
            (1, 0, Error::InvalidModSeq),
            (1, i64::MAX as u64 + 1, Error::InvalidModSeq),
            (1, u64::MAX, Error::InvalidModSeq),
        ] {
            row.checkpoint = Checkpoint {
                uid_validity,
                highest_modseq,
            };
            assert_eq!(
                budget.open(&session, Command::Select, TARGET, &row).err(),
                Some(expected)
            );
        }
        row.checkpoint = Checkpoint {
            uid_validity: u32::MAX,
            highest_modseq: i64::MAX as u64,
        };
        let selected = budget.open(&session, Command::Examine, TARGET, &row)?;
        assert_eq!(selected.folder(), TARGET.folder);
        assert_eq!(selected.checkpoint(), row.checkpoint);
        Ok(())
    }

    #[test]
    fn examine_policy_and_effective_rights_can_each_force_read_only() -> Result<(), Error> {
        let budget = TenantBudget::new(1, POLICY)?;
        let session = session(TARGET.folder);
        let current = snapshot(TARGET.folder);
        for (command, policy, grant, negative) in [
            (Command::Examine, false, DelegateRole::Owner.grant(), ""),
            (Command::Select, true, DelegateRole::Owner.grant(), ""),
            (Command::Select, false, DelegateRole::Reviewer.grant(), ""),
            (Command::Select, false, DelegateRole::Owner.grant(), "-swte"),
        ] {
            let mut row = snapshot(TARGET.folder);
            row.read_only = policy;
            let acl = row.mailbox.acl.as_mut().unwrap();
            acl.grant = grant;
            acl.negative_rights = negative;
            let selected = budget.open(&session, command, TARGET, &row)?;
            assert!(selected.is_read_only());
            for right in WRITES {
                assert_eq!(
                    selected.require_write(&session, &current, right),
                    Err(Error::ReadOnly)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn writable_select_still_requires_fresh_exact_right_and_epoch() -> Result<(), Error> {
        let budget = TenantBudget::new(1, POLICY)?;
        let session = session(TARGET.folder);
        let mut row = snapshot(TARGET.folder);
        row.mailbox.acl.as_mut().unwrap().grant = Grant::Active(&[Lookup, Read, SetSeen]);
        let selected = budget.open(&session, Command::Select, TARGET, &row)?;
        assert!(!selected.is_read_only());
        row.checkpoint.highest_modseq = 10;
        selected.require_write(&session, &row, SetSeen)?;
        for right in [WriteFlags, SetDeleted, Expunge, Read] {
            assert_eq!(
                selected.require_write(&session, &row, right),
                Err(Error::AccessDenied)
            );
        }
        row.read_only = true;
        assert_eq!(
            selected.require_write(&session, &row, SetSeen),
            Err(Error::ReadOnly)
        );
        row.read_only = false;
        row.checkpoint.highest_modseq = 8;
        assert_eq!(
            selected.require_write(&session, &row, SetSeen),
            Err(Error::InvalidModSeq)
        );
        row.checkpoint.uid_validity = 8;
        assert_eq!(
            selected.require_write(&session, &row, SetSeen),
            Err(Error::InvalidUidValidity)
        );
        row.mailbox.acl = None;
        assert_eq!(
            selected.require_write(&session, &row, SetSeen),
            Err(Error::AccessDenied)
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_scope_and_unbounded_or_inverted_limits() {
        for tenant in [-1, 0] {
            assert_eq!(
                TenantBudget::new(tenant, POLICY).err(),
                Some(Error::InvalidScope)
            );
        }
        for (max_per_user, max_per_tenant) in [(0, 1), (1, 0), (2, 1), (1, MAX_CONNECTIONS + 1)] {
            let policy = Policy {
                max_per_user,
                max_per_tenant,
            };
            assert_eq!(
                TenantBudget::new(1, policy).err(),
                Some(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn user_and_tenant_caps_are_atomic_isolated_and_released_on_drop() -> Result<(), Error> {
        let budget = TenantBudget::new(1, POLICY)?;
        let peer = budget.clone();
        let mut second = TARGET;
        second.folder.key.user_id = 5;
        let mut third = TARGET;
        third.folder.key.user_id = 6;
        let mut foreign = TARGET;
        foreign.folder.tenant_id = 7;
        let first = budget.open(
            &session(TARGET.folder),
            Command::Examine,
            TARGET,
            &snapshot(TARGET.folder),
        )?;
        assert_eq!(open(&peer, TARGET).err(), Some(Error::UserLimit));
        let other = open(&peer, second)?;
        assert_eq!(open(&budget, third).err(), Some(Error::TenantLimit));
        assert_eq!(open(&budget, foreign).err(), Some(Error::AccessDenied));
        let isolated = TenantBudget::new(7, POLICY)?;
        let same_user = open(&isolated, foreign)?;
        drop(first);
        drop(open(&peer, third)?);
        drop(other);
        assert_eq!(open(&isolated, foreign).err(), Some(Error::UserLimit));
        drop(same_user);
        assert!(budget.counts.lock().unwrap().users.is_empty());
        Ok(())
    }

    #[test]
    fn racing_opens_share_slots_even_for_identical_targets() -> Result<(), Error> {
        let budget = TenantBudget::new(
            1,
            Policy {
                max_per_user: 2,
                max_per_tenant: 3,
            },
        )?;
        let results = std::thread::scope(|scope| {
            let workers = std::array::from_fn::<_, 8, _>(|_| scope.spawn(|| open(&budget, TARGET)));
            workers.map(|worker| worker.join().unwrap())
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 2);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(Error::UserLimit)))
                .count(),
            6
        );
        drop(results);
        drop(open(&budget, TARGET)?);
        Ok(())
    }
}
