//! Console preflight for a public folder in one mailbox. Use fresh sealed
//! principals and trusted storage facts. Only a proposed ACL may be client
//! supplied. Resolve groups to individuals and fail incomplete reads closed.
//!
//! Keep one guard per binding across retries. Persist terminal evidence and
//! rotate the generation on reissue. Serialize the check and effect with
//! directory, hold and ACL changes. Recheck affected descendants when changing
//! inheritance. Success grants no independent access to mailbox contents.
#![forbid(unsafe_code)]

use crate::folder_acl_inherit_guard as acl;
pub use acl::{Ace, Effect, Folder, FolderAcl, Principal, Right, MAX_ACES_PER_FOLDER, MAX_DEPTH};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

/// Original server-pinned request identity. The target includes the tenant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub target: Folder,
    pub actor: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Inclusive, counting the root as level one.
    pub max_depth: usize,
    /// Counts all stored entries on each folder, including shadowed grants.
    pub max_aces_per_folder: usize,
}

/// Complete root-to-target path at the specified Unix second.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub as_of: i64,
    pub actor_active: bool,
    /// Directory-confirmed active mailbox owner. Missing or inactive means None.
    pub active_owner: Option<Principal>,
    /// Independently resolved public folder root, never inferred from the path.
    pub root_id: i64,
    pub path: &'a [FolderAcl<'a>],
    pub policy: Policy,
}

/// Deliver confirmed fences even if the other reads failed. Unknown evidence
/// denies this use without inventing a terminal event.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub revoked: Option<bool>,
    pub snapshot: Option<Snapshot<'a>>,
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    /// Check exactly this effective folder right for the authenticated actor.
    Check(Right),
    /// Replace all explicit ACEs at the target. Requires current folder Admin.
    Replace(&'a [Ace]),
}

/// Internal outcomes contain no names, addresses, identifiers or ACL data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    DepthExceeded,
    AceLimit,
    OrphanOwner,
    LegalHold,
    Revoked,
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.target.tenant_id;
        if self.guest
            || self.impersonated
            || self.agent
            || self.user != (binding.actor, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("system"))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl Guard {
    /// Pin the original operation. This alone confers no authority.
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        let target = binding.target;
        if binding.generation == Generation(0)
            || target.tenant_id <= 0
            || target.mailbox_id <= 0
            || target.folder_id <= 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Option<&Live<'_>>,
        operation: Operation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let access = Access {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
        };
        self.check(access, live, operation, now, |required, global| {
            admin.require_any_permission(required).is_ok()
                && (!global || admin.global_any(required))
        })
    }

    fn check(
        &mut self,
        access: Access<'_>,
        live: Option<&Live<'_>>,
        operation: Operation<'_>,
        now: i64,
        permitted: impl FnOnce(&[&str], bool) -> bool,
    ) -> Result<(), Denial> {
        use Denial::*;

        let live = live
            .filter(|row| row.binding == self.binding)
            .ok_or(Forbidden)?;
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        // Only the binding qualifies terminal evidence. Neither bad clocks
        // nor failed policy, identity or path reads can undo it on retry.
        let observed = match (live.revoked, live.legal_hold) {
            (Some(true), _) => Some(Revoked),
            (_, Some(true)) => Some(LegalHold),
            (Some(false), Some(false)) => None,
            _ => return Err(Forbidden),
        };
        if let Some(reason) = observed {
            self.terminal = Some(reason);
            return Err(reason);
        }
        let snapshot = live.snapshot.ok_or(Forbidden)?;
        let target = self.binding.target;
        if now < 0
            || snapshot.as_of != now
            || !snapshot.actor_active
            || snapshot.policy.tenant_id != target.tenant_id
        {
            return Err(Forbidden);
        }
        access.require_direct_user(self.binding)?;
        // An unrelated unrestricted role must never widen an OU-only grant.
        if !permitted(&crate::USERS_CREATE, access.roles > 1) {
            return Err(Forbidden);
        }
        snapshot.evaluate(self.binding, operation)
    }
}

impl Snapshot<'_> {
    fn evaluate(&self, binding: Binding, operation: Operation<'_>) -> Result<(), Denial> {
        use Denial::*;

        let policy = self.policy;
        if !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_ACES_PER_FOLDER).contains(&policy.max_aces_per_folder)
        {
            return Err(InvalidPolicy);
        }
        if self.path.len() > policy.max_depth {
            return Err(DepthExceeded);
        }
        let root = self.path.first().ok_or(Forbidden)?;
        if root.folder.folder_id != self.root_id {
            return Err(Forbidden);
        }
        let scope = acl::Scope {
            target: binding.target,
            owner: self.active_owner.ok_or(OrphanOwner)?,
        };
        // Apply the shared evaluator's direct, uncontested owner-Admin rule
        // to every public folder. Copy only bounded row descriptors, never ACEs.
        let mut rows = [*root; MAX_DEPTH];
        let path = rows.get_mut(..self.path.len()).ok_or(DepthExceeded)?;
        for (row, source) in path.iter_mut().zip(self.path) {
            if source.entries.len() > policy.max_aces_per_folder {
                return Err(AceLimit);
            }
            *row = FolderAcl {
                system: true,
                ..*source
            };
        }
        let actor = Principal {
            tenant_id: binding.target.tenant_id,
            actor_id: binding.actor.get(),
        };
        let required = match operation {
            Operation::Check(right) => right,
            Operation::Replace(_) => Right::Admin,
        };
        acl::evaluate(scope, path, actor, required).map_err(acl_denial)?;
        if let Operation::Replace(entries) = operation {
            if entries.len() > policy.max_aces_per_folder {
                return Err(AceLimit);
            }
            path.last_mut().ok_or(Forbidden)?.entries = entries;
            acl::validate_path(scope, path).map_err(acl_denial)?;
        }
        Ok(())
    }
}

fn acl_denial(error: acl::AclError) -> Denial {
    match error {
        acl::AclError::OwnerLockout => Denial::OrphanOwner,
        _ => Denial::Forbidden,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Operation::{Check, Replace};

    const TARGET: Folder = Folder {
        tenant_id: 7,
        mailbox_id: 8,
        folder_id: 9,
    };
    const OWNER: Principal = Principal {
        tenant_id: 7,
        actor_id: 10,
    };
    const ACTOR: Principal = Principal {
        actor_id: 11,
        ..OWNER
    };
    const CONTROL: Ace = Ace {
        principal: OWNER,
        right: Right::Admin,
        effect: Effect::Allow,
        inheritable: true,
    };
    const ADMIN: Ace = Ace {
        principal: ACTOR,
        ..CONTROL
    };
    const READ: Ace = Ace {
        right: Right::ReadItems,
        ..ADMIN
    };
    const DENY: Ace = Ace {
        effect: Effect::Deny,
        ..READ
    };
    const ROOT: FolderAcl<'static> = FolderAcl {
        folder: Folder {
            folder_id: 1,
            ..TARGET
        },
        parent_id: None,
        system: false,
        entries: &[CONTROL, ADMIN, READ],
    };
    const LEAF: FolderAcl<'static> = FolderAcl {
        folder: TARGET,
        parent_id: Some(1),
        entries: &[CONTROL],
        ..ROOT
    };
    const SNAPSHOT: Snapshot<'static> = Snapshot {
        as_of: 42,
        actor_active: true,
        active_owner: Some(OWNER),
        root_id: 1,
        path: &[ROOT, LEAF],
        policy: Policy {
            tenant_id: 7,
            max_depth: 2,
            max_aces_per_folder: 3,
        },
    };
    const READ_CHECK: Operation<'static> = Check(Right::ReadItems);

    fn binding() -> Binding {
        Binding {
            target: TARGET,
            actor: ActorId::new(ACTOR.actor_id).unwrap(),
            generation: Generation(3),
        }
    }

    fn access() -> Access<'static> {
        let identity = (binding().actor, binding().generation);
        Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            sod: None,
        }
    }

    fn live(snapshot: Snapshot<'_>) -> Live<'_> {
        Live {
            binding: binding(),
            revoked: Some(false),
            legal_hold: Some(false),
            snapshot: Some(snapshot),
        }
    }

    fn allowed(required: &[&str], global: bool) -> bool {
        required == ["users.create"] && !global
    }

    fn check(snapshot: Snapshot<'_>, operation: Operation<'_>) -> Result<(), Denial> {
        Guard::new(binding()).unwrap().check(
            access(),
            Some(&live(snapshot)),
            operation,
            42,
            allowed,
        )
    }

    fn no_lookup(_: &[&str], _: bool) -> bool {
        panic!("unexpected permission lookup")
    }

    #[test]
    fn direct_user_and_scope_are_required_before_permissions() {
        let mut guard = Guard::new(binding()).unwrap();
        let other = (ActorId::new(12).unwrap(), Generation(3));
        let zero = (binding().actor, Generation(0));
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
                domain: None,
                ..access()
            },
            Access {
                domain: Some(6),
                admin_scope: None,
                ..access()
            },
            Access {
                admin_scope: Some(6),
                roles: 2,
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
            Access {
                admin: other,
                ..access()
            },
            Access {
                user: other,
                admin: other,
                ..access()
            },
            Access {
                admin: (binding().actor, Generation(4)),
                ..access()
            },
            Access {
                user: zero,
                admin: zero,
                ..access()
            },
        ] {
            assert_eq!(
                guard.check(invalid, Some(&live(SNAPSHOT)), READ_CHECK, 42, no_lookup),
                Err(Forbidden)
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
            assert!(matches!(
                Guard::new(Binding {
                    target,
                    ..binding()
                }),
                Err(Forbidden)
            ));
        }
        assert!(matches!(
            Guard::new(Binding {
                generation: Generation(0),
                ..binding()
            }),
            Err(Forbidden)
        ));
    }

    #[test]
    fn exact_system_class_and_permission_specific_unrestricted_grant() {
        let mut guard = Guard::new(binding()).unwrap();
        let facts = live(SNAPSHOT);
        for classes in [
            vec![],
            vec!["security"],
            vec!["audit"],
            vec!["System"],
            vec!["system", "audit"],
        ] {
            let classes = classes.into_iter().map(String::from).collect();
            let invalid = Access {
                sod: Some(&classes),
                ..access()
            };
            assert_eq!(
                guard.check(invalid, Some(&facts), READ_CHECK, 42, no_lookup),
                Err(Forbidden)
            );
        }
        let system = BTreeSet::from(["system".to_owned()]);
        for scope in [None, Some(7)] {
            let admin = || Access {
                admin_scope: scope,
                sod: Some(&system),
                ..access()
            };
            assert_eq!(
                guard.check(admin(), Some(&facts), READ_CHECK, 42, allowed),
                Ok(())
            );
            assert_eq!(
                guard.check(
                    admin(),
                    Some(&facts),
                    READ_CHECK,
                    42,
                    |required, _| required == ["users.delete"]
                ),
                Err(Forbidden)
            );
            let multi = || Access {
                roles: 2,
                ..admin()
            };
            assert_eq!(
                guard.check(multi(), Some(&facts), READ_CHECK, 42, allowed),
                Err(Forbidden)
            );
            assert_eq!(
                guard.check(
                    multi(),
                    Some(&facts),
                    READ_CHECK,
                    42,
                    |required, global| global && required == ["users.create"]
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn matching_fences_survive_invalid_time_missing_facts_and_clean_retries() {
        for (revoked, legal_hold, reason) in [
            (Some(true), None, Revoked),
            (None, Some(true), LegalHold),
            (Some(true), Some(true), Revoked),
        ] {
            let mut guard = Guard::new(binding()).unwrap();
            let evidence = Live {
                revoked,
                legal_hold,
                snapshot: None,
                ..live(SNAPSHOT)
            };
            let inactive = Access {
                guest: true,
                ..access()
            };
            assert_eq!(
                guard.check(inactive, Some(&evidence), READ_CHECK, -1, no_lookup),
                Err(reason)
            );
            assert_eq!(
                guard.check(access(), None, READ_CHECK, -1, no_lookup),
                Err(Forbidden)
            );
            let missing = Live {
                revoked: None,
                legal_hold: None,
                snapshot: None,
                ..live(SNAPSHOT)
            };
            assert_eq!(
                guard.check(access(), Some(&missing), READ_CHECK, -1, no_lookup),
                Err(reason)
            );
            let foreign = Live {
                binding: Binding {
                    target: Folder {
                        tenant_id: 6,
                        ..TARGET
                    },
                    ..binding()
                },
                ..live(SNAPSHOT)
            };
            assert_eq!(
                guard.check(access(), Some(&foreign), READ_CHECK, 42, no_lookup),
                Err(Forbidden)
            );
            let later = Live {
                revoked: Some(true),
                legal_hold: Some(true),
                ..live(SNAPSHOT)
            };
            for row in [later, live(SNAPSHOT)] {
                assert_eq!(
                    guard.check(access(), Some(&row), READ_CHECK, 42, no_lookup),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn foreign_and_unknown_evidence_cannot_poison_or_authorize() {
        let mut guard = Guard::new(binding()).unwrap();
        let facts = live(SNAPSHOT);
        for foreign in [
            Binding {
                target: Folder {
                    tenant_id: 6,
                    ..TARGET
                },
                ..binding()
            },
            Binding {
                target: Folder {
                    mailbox_id: 6,
                    ..TARGET
                },
                ..binding()
            },
            Binding {
                target: ROOT.folder,
                ..binding()
            },
            Binding {
                actor: ActorId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let evidence = Live {
                binding: foreign,
                revoked: Some(true),
                legal_hold: Some(true),
                ..facts
            };
            assert_eq!(
                guard.check(access(), Some(&evidence), READ_CHECK, 42, no_lookup),
                Err(Forbidden)
            );
        }
        for row in [
            None,
            Some(Live {
                legal_hold: None,
                ..facts
            }),
            Some(Live {
                revoked: None,
                ..facts
            }),
            Some(Live {
                snapshot: None,
                ..facts
            }),
            Some(live(Snapshot {
                actor_active: false,
                ..SNAPSHOT
            })),
            Some(live(Snapshot {
                as_of: 41,
                ..SNAPSHOT
            })),
            Some(live(Snapshot {
                policy: Policy {
                    tenant_id: 6,
                    ..SNAPSHOT.policy
                },
                ..SNAPSHOT
            })),
        ] {
            assert_eq!(
                guard.check(access(), row.as_ref(), READ_CHECK, 42, no_lookup),
                Err(Forbidden)
            );
        }
        let bad_time = live(Snapshot {
            as_of: -1,
            ..SNAPSHOT
        });
        assert_eq!(
            guard.check(access(), Some(&bad_time), READ_CHECK, -1, no_lookup),
            Err(Forbidden)
        );
        assert_eq!(
            guard.check(access(), Some(&facts), READ_CHECK, 42, allowed),
            Ok(())
        );
    }

    fn path_check(path: &[FolderAcl<'_>]) -> Result<(), Denial> {
        check(Snapshot { path, ..SNAPSHOT }, READ_CHECK)
    }

    #[test]
    fn effective_right_is_exact_and_denies_win_in_both_directions() {
        assert_eq!(check(SNAPSHOT, READ_CHECK), Ok(()));
        assert_eq!(check(SNAPSHOT, Check(Right::DeleteItems)), Err(Forbidden));
        let local = Ace {
            inheritable: false,
            ..DENY
        };
        for entries in [[CONTROL, local, READ], [CONTROL, READ, local]] {
            assert_eq!(
                path_check(&[
                    ROOT,
                    FolderAcl {
                        entries: &entries,
                        ..LEAF
                    }
                ]),
                Err(Forbidden)
            );
        }
        let leaf = FolderAcl {
            entries: &[CONTROL, READ],
            ..LEAF
        };
        let denied = FolderAcl {
            entries: &[CONTROL, DENY],
            ..ROOT
        };
        assert_eq!(path_check(&[denied, leaf]), Err(Forbidden));
        let entries = [CONTROL, local];
        let local_only = FolderAcl {
            entries: &entries,
            ..ROOT
        };
        assert_eq!(path_check(&[local_only, leaf]), Ok(()));
        assert_eq!(path_check(&[local_only, LEAF]), Err(Forbidden));
        let other = Ace {
            principal: OWNER,
            ..DENY
        };
        let entries = [CONTROL, other];
        assert_eq!(
            path_check(&[
                ROOT,
                FolderAcl {
                    entries: &entries,
                    ..LEAF
                }
            ]),
            Ok(())
        );
    }

    #[test]
    fn only_the_old_acl_can_authorize_replacement() {
        let replace = Replace(&[CONTROL, ADMIN]);
        assert_eq!(check(SNAPSHOT, replace), Ok(()));
        let deny_admin = Ace {
            effect: Effect::Deny,
            ..ADMIN
        };
        let no_admin = FolderAcl {
            entries: &[CONTROL],
            ..ROOT
        };
        let entries = [CONTROL, deny_admin];
        let denied = FolderAcl {
            entries: &entries,
            ..ROOT
        };
        let grant = FolderAcl {
            entries: &[CONTROL, ADMIN],
            ..LEAF
        };
        for path in [[no_admin, LEAF], [denied, grant]] {
            assert_eq!(
                check(
                    Snapshot {
                        path: &path,
                        ..SNAPSHOT
                    },
                    replace
                ),
                Err(Forbidden)
            );
        }
        let foreign = Ace {
            principal: Principal {
                tenant_id: 6,
                ..ACTOR
            },
            ..READ
        };
        assert_eq!(
            check(SNAPSHOT, Replace(&[CONTROL, foreign])),
            Err(Forbidden)
        );
        assert_eq!(
            path_check(&[
                ROOT,
                FolderAcl {
                    entries: &[CONTROL, foreign],
                    ..LEAF
                }
            ]),
            Err(Forbidden)
        );
    }

    #[test]
    fn every_level_and_replacement_needs_an_active_direct_owner() {
        assert_eq!(
            check(
                Snapshot {
                    active_owner: None,
                    ..SNAPSHOT
                },
                READ_CHECK
            ),
            Err(OrphanOwner)
        );
        for owner in [
            Principal {
                actor_id: 0,
                ..OWNER
            },
            Principal {
                tenant_id: 6,
                ..OWNER
            },
        ] {
            assert_eq!(
                check(
                    Snapshot {
                        active_owner: Some(owner),
                        ..SNAPSHOT
                    },
                    READ_CHECK
                ),
                Err(Forbidden)
            );
        }
        let deny = Ace {
            effect: Effect::Deny,
            ..CONTROL
        };
        let invalid: [&[Ace]; 3] = [&[], &[ADMIN], &[CONTROL, deny]];
        for entries in invalid {
            assert_eq!(
                path_check(&[FolderAcl { entries, ..ROOT }, LEAF]),
                Err(OrphanOwner)
            );
            assert_eq!(
                path_check(&[ROOT, FolderAcl { entries, ..LEAF }]),
                Err(OrphanOwner)
            );
            assert_eq!(check(SNAPSHOT, Replace(entries)), Err(OrphanOwner));
        }
    }

    #[test]
    fn ancestry_must_be_complete_acyclic_and_in_the_same_mailbox() {
        assert_eq!(path_check(&[]), Err(Forbidden));
        assert_eq!(path_check(&[ROOT]), Err(Forbidden));
        assert_eq!(
            path_check(&[FolderAcl {
                parent_id: None,
                ..LEAF
            }]),
            Err(Forbidden)
        );
        for parent_id in [None, Some(2), Some(9)] {
            assert_eq!(
                path_check(&[ROOT, FolderAcl { parent_id, ..LEAF }]),
                Err(Forbidden)
            );
        }
        for folder in [
            Folder {
                tenant_id: 6,
                ..ROOT.folder
            },
            Folder {
                mailbox_id: 6,
                ..ROOT.folder
            },
        ] {
            assert_eq!(
                path_check(&[FolderAcl { folder, ..ROOT }, LEAF]),
                Err(Forbidden)
            );
        }
        let repeat = FolderAcl {
            parent_id: Some(1),
            ..ROOT
        };
        let cycle = Snapshot {
            path: &[ROOT, repeat, LEAF],
            policy: Policy {
                max_depth: 3,
                ..SNAPSHOT.policy
            },
            ..SNAPSHOT
        };
        assert_eq!(check(cycle, READ_CHECK), Err(Forbidden));
    }

    #[test]
    fn root_counts_and_the_full_depth_must_be_checked() {
        let mut path = vec![ROOT];
        let mut parent_id = Some(ROOT.folder.folder_id);
        for level in 2..=MAX_DEPTH + 1 {
            let folder_id = i64::try_from(level).unwrap() + TARGET.folder_id;
            let leaf = FolderAcl { parent_id, ..LEAF };
            path.push(leaf);
            let snapshot = Snapshot {
                path: &path,
                policy: Policy {
                    max_depth: MAX_DEPTH,
                    ..SNAPSHOT.policy
                },
                ..SNAPSHOT
            };
            let expected = if level > MAX_DEPTH {
                Err(DepthExceeded)
            } else {
                Ok(())
            };
            assert_eq!(check(snapshot, READ_CHECK), expected);
            path.last_mut().unwrap().folder.folder_id = folder_id;
            parent_id = Some(folder_id);
        }
    }

    #[test]
    fn ceilings_reject_invalid_policy_and_count_all_rows_before_matching() {
        let mut snapshot = SNAPSHOT;
        for depth in [0, MAX_DEPTH + 1, usize::MAX] {
            snapshot.policy.max_depth = depth;
            assert_eq!(check(snapshot, READ_CHECK), Err(InvalidPolicy));
        }
        snapshot.policy.max_depth = 1;
        assert_eq!(check(snapshot, READ_CHECK), Err(DepthExceeded));
        snapshot.policy.max_depth = MAX_DEPTH;
        for count in [0, MAX_ACES_PER_FOLDER + 1, usize::MAX] {
            snapshot.policy.max_aces_per_folder = count;
            assert_eq!(check(snapshot, READ_CHECK), Err(InvalidPolicy));
        }
        snapshot.policy.max_aces_per_folder = 2;
        assert_eq!(check(snapshot, READ_CHECK), Err(AceLimit));
        snapshot.policy.max_aces_per_folder = MAX_ACES_PER_FOLDER;
        let mut entries = vec![CONTROL; MAX_ACES_PER_FOLDER];
        assert_eq!(check(snapshot, Replace(&entries)), Ok(()));
        entries.push(DENY);
        assert_eq!(check(snapshot, Replace(&entries)), Err(AceLimit));
        let path = [
            ROOT,
            FolderAcl {
                entries: &entries,
                ..LEAF
            },
        ];
        assert_eq!(
            check(
                Snapshot {
                    path: &path,
                    ..snapshot
                },
                READ_CHECK
            ),
            Err(AceLimit)
        );
    }
}
