//! Pure Exchange folder ACL checks. Supply a complete, current root-to-target
//! path with parent links, system flags and ownership resolved from storage.
//! Resolve trustees to individual principals first. Fail the read on missing
//! facts or unsupported rights. Never substitute an empty ACL for a failed read.
//! These checks do not authenticate callers or authorize administrative writes.
#![forbid(unsafe_code)]

pub use crate::delegate_inbox_guard::{Folder, Principal};

/// Match the Exchange public folder planner. The root counts as level one.
pub const MAX_DEPTH: usize = 32;
pub const MAX_ACES_PER_FOLDER: usize = 4096;

#[derive(Clone, Copy)]
pub struct Scope {
    pub target: Folder,
    pub owner: Principal,
}

/// Independent folder rights. Admin covers the folder ACL only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Right {
    ViewFolder,
    CreateSubfolder,
    ReadItems,
    CreateItems,
    EditItems,
    DeleteItems,
    Admin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    Allow,
    Deny,
}

/// One explicit right on the containing folder.
#[derive(Clone, Copy)]
pub struct Ace {
    pub principal: Principal,
    pub right: Right,
    pub effect: Effect,
    /// Also applies to every descendant.
    pub inheritable: bool,
}

#[derive(Clone, Copy)]
pub struct FolderAcl<'a> {
    pub folder: Folder,
    /// Only the root has no parent.
    pub parent_id: Option<i64>,
    pub system: bool,
    pub entries: &'a [Ace],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AclError {
    InvalidScope,
    InvalidPath,
    DepthExceeded,
    TooManyEntries,
    InvalidPrincipal,
    OwnerLockout,
    Denied,
    NoGrant,
}

fn validate_principal(principal: Principal, tenant_id: i64) -> Result<(), AclError> {
    if principal.tenant_id != tenant_id || principal.actor_id <= 0 {
        return Err(AclError::InvalidPrincipal);
    }
    Ok(())
}

/// Check the proposed complete ACLs before replacement. For an ancestor
/// change, check every affected system folder's path in the same snapshot.
/// An inherited Admin allow cannot replace the owner's direct grant.
pub fn validate_path(scope: Scope, path: &[FolderAcl<'_>]) -> Result<(), AclError> {
    let target = scope.target;
    if target.tenant_id <= 0 || target.mailbox_id <= 0 || target.folder_id <= 0 {
        return Err(AclError::InvalidScope);
    }
    validate_principal(scope.owner, target.tenant_id)?;
    if path.len() > MAX_DEPTH {
        return Err(AclError::DepthExceeded);
    }
    if path.last().map(|row| row.folder) != Some(target) {
        return Err(AclError::InvalidPath);
    }

    let mut parent_id = None;
    let mut inherited_owner_deny = false;
    for (index, row) in path.iter().enumerate() {
        let folder = row.folder;
        if folder.tenant_id != target.tenant_id
            || folder.mailbox_id != target.mailbox_id
            || folder.folder_id <= 0
            || row.parent_id != parent_id
            || path.iter().take(index).any(|seen| seen.folder == folder)
        {
            return Err(AclError::InvalidPath);
        }
        parent_id = Some(folder.folder_id);
        if row.entries.len() > MAX_ACES_PER_FOLDER {
            return Err(AclError::TooManyEntries);
        }

        let mut owner_allow = false;
        let mut owner_deny = inherited_owner_deny;
        for ace in row.entries {
            validate_principal(ace.principal, target.tenant_id)?;
            if ace.principal == scope.owner && ace.right == Right::Admin {
                match ace.effect {
                    Effect::Allow => owner_allow = true,
                    Effect::Deny => {
                        owner_deny = true;
                        inherited_owner_deny |= ace.inheritable;
                    }
                }
            }
        }
        if row.system && (!owner_allow || owner_deny) {
            return Err(AclError::OwnerLockout);
        }
    }
    Ok(())
}

/// Only success grants the requested right. Any applicable deny wins,
/// regardless of entry order or distance from the target.
pub fn evaluate(
    scope: Scope,
    path: &[FolderAcl<'_>],
    principal: Principal,
    right: Right,
) -> Result<(), AclError> {
    validate_path(scope, path)?;
    validate_principal(principal, scope.target.tenant_id)?;

    let mut allowed = false;
    for row in path {
        for ace in row.entries {
            if ace.principal != principal || ace.right != right {
                continue;
            }
            if row.folder != scope.target && !ace.inheritable {
                continue;
            }
            match ace.effect {
                Effect::Deny => return Err(AclError::Denied),
                Effect::Allow => allowed = true,
            }
        }
    }
    if allowed {
        Ok(())
    } else {
        Err(AclError::NoGrant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AclError::*;
    use Right::{Admin, ReadItems};

    const OWNER: Principal = Principal {
        tenant_id: 1,
        actor_id: 2,
    };
    const USER: Principal = Principal {
        actor_id: 3,
        ..OWNER
    };
    const TARGET: Folder = Folder {
        tenant_id: 1,
        mailbox_id: 4,
        folder_id: 6,
    };
    const SCOPE: Scope = Scope {
        target: TARGET,
        owner: OWNER,
    };
    const READ: Ace = Ace {
        principal: USER,
        right: ReadItems,
        effect: Effect::Allow,
        inheritable: true,
    };
    const DENY: Ace = Ace {
        effect: Effect::Deny,
        ..READ
    };
    const SELF_ADMIN: Ace = Ace {
        principal: OWNER,
        right: Admin,
        ..READ
    };

    fn root(entries: &[Ace]) -> FolderAcl<'_> {
        FolderAcl {
            folder: Folder {
                folder_id: 5,
                ..TARGET
            },
            parent_id: None,
            system: false,
            entries,
        }
    }

    fn child(entries: &[Ace]) -> FolderAcl<'_> {
        FolderAcl {
            folder: TARGET,
            parent_id: Some(5),
            system: false,
            entries,
        }
    }

    fn read(path: &[FolderAcl<'_>]) -> Result<(), AclError> {
        evaluate(SCOPE, path, USER, ReadItems)
    }

    #[test]
    fn inheritance_is_opt_in_and_specific_to_principal_and_right() {
        let local = Ace {
            inheritable: false,
            ..READ
        };
        assert_eq!(read(&[root(&[]), child(&[])]), Err(NoGrant));
        assert_eq!(read(&[root(&[local]), child(&[])]), Err(NoGrant));
        assert_eq!(read(&[root(&[]), child(&[local])]), Ok(()));
        let path = [root(&[READ]), child(&[])];
        assert_eq!(read(&path), Ok(()));
        assert_eq!(evaluate(SCOPE, &path, OWNER, ReadItems), Err(NoGrant));
        assert_eq!(evaluate(SCOPE, &path, USER, Admin), Err(NoGrant));
    }

    #[test]
    fn explicit_deny_beats_inherited_and_local_allows_in_either_order() {
        let local_deny = Ace {
            inheritable: false,
            ..DENY
        };
        let parent = root(&[READ]);
        assert_eq!(read(&[parent, child(&[local_deny])]), Err(Denied));
        for entries in [[READ, local_deny], [local_deny, READ]] {
            assert_eq!(read(&[parent, child(&entries)]), Err(Denied));
        }
        assert_eq!(read(&[root(&[local_deny]), child(&[READ])]), Ok(()));
        assert_eq!(read(&[root(&[DENY]), child(&[READ])]), Err(Denied));
    }

    #[test]
    fn system_owner_needs_direct_uncontested_admin_even_for_delegate_checks() {
        let parent = root(&[SELF_ADMIN, READ]);
        let system = FolderAcl {
            system: true,
            ..child(&[SELF_ADMIN])
        };
        assert_eq!(read(&[parent, system]), Ok(()));
        assert_eq!(evaluate(SCOPE, &[parent, system], OWNER, Admin), Ok(()));
        let other_admin = Ace {
            principal: USER,
            ..SELF_ADMIN
        };
        let deny_admin = Ace {
            effect: Effect::Deny,
            ..SELF_ADMIN
        };
        let replacements: [&[Ace]; 3] = [&[], &[other_admin], &[deny_admin, SELF_ADMIN]];
        for entries in replacements {
            assert_eq!(
                read(&[parent, FolderAcl { entries, ..system }]),
                Err(OwnerLockout)
            );
        }
        assert_eq!(
            validate_path(SCOPE, &[root(&[deny_admin]), system]),
            Err(OwnerLockout)
        );
        let local = Ace {
            inheritable: false,
            ..deny_admin
        };
        assert_eq!(validate_path(SCOPE, &[root(&[local]), system]), Ok(()));
        assert_eq!(validate_path(SCOPE, &[root(&[]), child(&[])]), Ok(()));
    }

    #[test]
    fn a_deny_only_affects_the_matching_principal_and_right() {
        let owner_read_deny = Ace {
            principal: OWNER,
            ..DENY
        };
        let user_admin_deny = Ace {
            right: Admin,
            ..DENY
        };
        let entries = [owner_read_deny, user_admin_deny];
        let path = [
            root(&entries),
            FolderAcl {
                system: true,
                ..child(&[SELF_ADMIN, READ])
            },
        ];
        assert_eq!(read(&path), Ok(()));
        assert_eq!(evaluate(SCOPE, &path, OWNER, Admin), Ok(()));
        assert_eq!(evaluate(SCOPE, &path, OWNER, ReadItems), Err(Denied));
        assert_eq!(evaluate(SCOPE, &path, USER, Admin), Err(Denied));
    }

    #[test]
    fn system_ancestors_are_checked_independently() {
        let parent = FolderAcl {
            system: true,
            ..root(&[])
        };
        assert_eq!(
            read(&[parent, child(&[SELF_ADMIN, READ])]),
            Err(OwnerLockout)
        );
    }

    #[test]
    fn foreign_or_invalid_principals_invalidate_even_unrelated_entries() {
        for principal in [
            Principal {
                tenant_id: 9,
                ..USER
            },
            Principal {
                actor_id: 0,
                ..USER
            },
            Principal {
                actor_id: -1,
                ..USER
            },
        ] {
            let bad = Ace {
                principal,
                inheritable: false,
                ..SELF_ADMIN
            };
            assert_eq!(read(&[root(&[bad]), child(&[READ])]), Err(InvalidPrincipal));
            assert_eq!(read(&[root(&[DENY]), child(&[bad])]), Err(InvalidPrincipal));
            let path = [root(&[READ]), child(&[])];
            assert_eq!(
                evaluate(SCOPE, &path, principal, ReadItems),
                Err(InvalidPrincipal)
            );
            let scope = Scope {
                owner: principal,
                ..SCOPE
            };
            assert_eq!(validate_path(scope, &path), Err(InvalidPrincipal));
        }
    }

    #[test]
    fn paths_must_be_complete_acyclic_and_bound_to_the_target() {
        let parent = root(&[READ]);
        let leaf = child(&[READ]);
        assert_eq!(read(&[]), Err(InvalidPath));
        assert_eq!(read(&[leaf]), Err(InvalidPath));
        assert_eq!(read(&[parent]), Err(InvalidPath));
        for parent_id in [None, Some(0), Some(6), Some(7)] {
            assert_eq!(
                read(&[parent, FolderAcl { parent_id, ..leaf }]),
                Err(InvalidPath)
            );
        }
        let repeated = FolderAcl {
            parent_id: Some(6),
            ..parent
        };
        assert_eq!(read(&[parent, leaf, repeated, leaf]), Err(InvalidPath));
        for folder in [
            Folder {
                tenant_id: 9,
                ..parent.folder
            },
            Folder {
                mailbox_id: 8,
                ..parent.folder
            },
            Folder {
                folder_id: 0,
                ..parent.folder
            },
        ] {
            let linked = FolderAcl {
                parent_id: Some(folder.folder_id),
                ..leaf
            };
            assert_eq!(
                read(&[FolderAcl { folder, ..parent }, linked]),
                Err(InvalidPath)
            );
        }
        for target in [
            Folder {
                tenant_id: 0,
                ..TARGET
            },
            Folder {
                mailbox_id: -1,
                ..TARGET
            },
            Folder {
                folder_id: 0,
                ..TARGET
            },
        ] {
            let scope = Scope { target, ..SCOPE };
            assert_eq!(validate_path(scope, &[parent, leaf]), Err(InvalidScope));
        }
    }

    #[test]
    fn depth_counts_the_root_and_never_truncates_the_chain() {
        let mut path = vec![root(&[READ])];
        for id in 6..=5 + MAX_DEPTH as i64 {
            let folder = Folder {
                folder_id: id,
                ..TARGET
            };
            path.push(FolderAcl {
                folder,
                parent_id: Some(id - 1),
                ..child(&[])
            });
            let scope = Scope {
                target: folder,
                ..SCOPE
            };
            let expected = if path.len() > MAX_DEPTH {
                Err(DepthExceeded)
            } else {
                Ok(())
            };
            assert_eq!(evaluate(scope, &path, USER, ReadItems), expected);
        }
    }

    #[test]
    fn cap_counts_all_entries_per_folder_before_matching() {
        let mut entries = vec![READ; MAX_ACES_PER_FOLDER];
        assert_eq!(read(&[root(&entries), child(&entries)]), Ok(()));
        entries.push(DENY);
        assert_eq!(read(&[root(&entries), child(&[READ])]), Err(TooManyEntries));
        assert_eq!(read(&[root(&[READ]), child(&entries)]), Err(TooManyEntries));
    }
}
