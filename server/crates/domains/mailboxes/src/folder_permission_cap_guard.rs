//! Preflight a complete replacement of one Exchange folder's explicit ACL.
//! Supply direct session facts from authentication and a complete, current
//! snapshot from storage. Resolve groups to individuals before admission.
//! Only the target selector and proposed ACEs may come from the request.
//!
//! Folder Admin covers the ACL only. Console writes still require the live
//! users.create gate. Serialize this check with quota changes, revocation and the
//! replacement. Recheck affected descendants before changing inheritance.
#![forbid(unsafe_code)]

use crate::folder_acl_inherit_guard as acl;
pub use acl::{
    Ace, Effect, Folder, FolderAcl, Principal, Right, Scope, MAX_ACES_PER_FOLDER, MAX_DEPTH,
};
use std::collections::HashMap;

/// Per-tenant working set, independent of other tenants' activity.
pub const MAX_DELEGATES_PER_TENANT: usize = 65_536;
// Include the owner, deny-only trustees and candidates on the entire path.
const MAX_TRUSTEES: usize = MAX_DELEGATES_PER_TENANT + MAX_DEPTH * MAX_ACES_PER_FOLDER + 1;

#[derive(Clone, Copy)]
pub struct Actor {
    pub principal: Principal,
    pub active: bool,
    pub is_guest: bool,
    pub impersonated: bool,
    pub agent: bool,
    /// First excluded Unix second. None means explicitly non-expiring.
    pub expires_at: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Root counts as one level.
    pub max_depth: usize,
    pub max_aces_per_folder: usize,
    /// Zero disables delegation.
    pub max_delegates_per_tenant: usize,
    /// Distinct guests with local or inherited allows. Zero disables guests.
    pub max_guests_per_folder: usize,
}

/// One trusted directory row per principal. Guest accounts use the local
/// tenant's principal ID. Never accept guest classification from an ACE.
#[derive(Clone, Copy)]
pub struct Trustee {
    pub principal: Principal,
    pub external_guest: bool,
    /// Has a non-owner allow on any other folder in this tenant, across
    /// all mailboxes. Exclude only the exact target being replaced.
    pub delegate_elsewhere: bool,
}

pub struct Snapshot<'a> {
    pub scope: Scope,
    /// Current root through target, including the target's old ACL.
    pub path: &'a [FolderAcl<'a>],
    pub policy: Policy,
    /// All delegates elsewhere, the actor, owner and every trustee on the
    /// proposed path. A partial read invalidates the entire snapshot.
    pub trustees: &'a [Trustee],
}

/// Fixed categories only. Missing authority and missing resources coincide.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    DepthExceeded,
    AceLimit,
    DelegateLimit,
    GuestLimit,
    GuestRight,
    OwnerLockout,
}

fn require_direct_user(actor: Actor, target: Folder, now: i64) -> Result<(), Denial> {
    if now < 0
        || target.tenant_id <= 0
        || target.mailbox_id <= 0
        || target.folder_id <= 0
        || actor.principal.tenant_id != target.tenant_id
        || actor.principal.actor_id <= 0
        || !actor.active
        || actor.is_guest
        || actor.impersonated
        || actor.agent
        || actor.expires_at.is_some_and(|end| now >= end)
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

struct Usage {
    guest: bool,
    delegate: bool,
    guest_on_target: bool,
}

impl Snapshot<'_> {
    fn usage(&self, actor: Principal) -> Result<HashMap<i64, Usage>, Denial> {
        use Denial::*;

        if self.trustees.len() > MAX_TRUSTEES {
            return Err(Forbidden);
        }
        let mut usage = HashMap::new();
        // Until the directory confirms the actor, all failures look alike.
        usage
            .try_reserve(self.trustees.len())
            .map_err(|_| Forbidden)?;
        for row in self.trustees {
            if row.principal.tenant_id != self.scope.target.tenant_id || row.principal.actor_id <= 0
            {
                return Err(Forbidden);
            }
            let entry = Usage {
                guest: row.external_guest,
                delegate: row.delegate_elsewhere,
                guest_on_target: false,
            };
            if usage.insert(row.principal.actor_id, entry).is_some() {
                return Err(Forbidden);
            }
        }
        for principal in [actor, self.scope.owner] {
            if usage.get(&principal.actor_id).is_none_or(|row| row.guest) {
                return Err(Forbidden);
            }
        }
        Ok(usage)
    }
}

/// Pass None for missing, stale or ambiguous evidence. Only the existing
/// ACL can authorize the actor. Neither a proposed self-grant nor ownership
/// alone overrides an applicable deny.
pub fn validate_replacement(
    actor: Actor,
    target: Folder,
    live: Option<&Snapshot<'_>>,
    proposed: &[Ace],
    now: i64,
) -> Result<(), Denial> {
    use Denial::*;

    require_direct_user(actor, target, now)?;
    let live = live.ok_or(Forbidden)?;
    let policy = live.policy;
    if live.scope.target != target || policy.tenant_id != target.tenant_id {
        return Err(Forbidden);
    }
    acl::evaluate(live.scope, live.path, actor.principal, Right::Admin).map_err(|_| Forbidden)?;

    let mut usage = live.usage(actor.principal)?;
    if !(1..=MAX_DEPTH).contains(&policy.max_depth)
        || !(1..=MAX_ACES_PER_FOLDER).contains(&policy.max_aces_per_folder)
        || policy.max_delegates_per_tenant > MAX_DELEGATES_PER_TENANT
        || policy.max_guests_per_folder > MAX_ACES_PER_FOLDER
    {
        return Err(InvalidPolicy);
    }
    if live.path.len() > policy.max_depth {
        return Err(DepthExceeded);
    }

    let mut direct_owner_admin = false;
    for folder in live.path {
        let local = folder.folder == target;
        let entries = if local { proposed } else { folder.entries };
        if entries.len() > policy.max_aces_per_folder {
            return Err(AceLimit);
        }
        for ace in entries {
            if ace.principal.tenant_id != target.tenant_id {
                return Err(Forbidden);
            }
            let row = usage.get_mut(&ace.principal.actor_id).ok_or(Forbidden)?;
            let applies = local || ace.inheritable;
            if ace.principal == live.scope.owner {
                if applies && ace.right == Right::Admin {
                    match ace.effect {
                        Effect::Deny => return Err(OwnerLockout),
                        Effect::Allow => direct_owner_admin |= local,
                    }
                }
                continue;
            }
            // Charge stored allows even when shadowed. Removing a deny must
            // never uncover a forbidden guest grant or bypass a quota.
            if ace.effect == Effect::Allow {
                row.delegate = true;
                if row.guest && applies {
                    if matches!(ace.right, Right::Admin | Right::DeleteItems) {
                        return Err(GuestRight);
                    }
                    row.guest_on_target = true;
                }
            }
        }
    }
    if !direct_owner_admin {
        return Err(OwnerLockout);
    }
    if usage.values().filter(|row| row.delegate).count() > policy.max_delegates_per_tenant {
        return Err(DelegateLimit);
    }
    if usage.values().filter(|row| row.guest_on_target).count() > policy.max_guests_per_folder {
        return Err(GuestLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Right::{Admin, DeleteItems, ReadItems};

    const OWNER: Principal = Principal {
        tenant_id: 10,
        actor_id: 11,
    };
    const MEMBER: Principal = Principal {
        actor_id: 12,
        ..OWNER
    };
    const GUEST: Principal = Principal {
        actor_id: 13,
        ..OWNER
    };
    const TARGET: Folder = Folder {
        tenant_id: 10,
        mailbox_id: 20,
        folder_id: 30,
    };
    const ACTOR: Actor = Actor {
        principal: OWNER,
        active: true,
        is_guest: false,
        impersonated: false,
        agent: false,
        expires_at: Some(100),
    };
    const POLICY: Policy = Policy {
        tenant_id: 10,
        max_depth: 2,
        max_aces_per_folder: 4,
        max_delegates_per_tenant: 2,
        max_guests_per_folder: 1,
    };
    const OWNER_ROW: Trustee = Trustee {
        principal: OWNER,
        external_guest: false,
        delegate_elsewhere: false,
    };
    const MEMBER_ROW: Trustee = Trustee {
        principal: MEMBER,
        ..OWNER_ROW
    };
    const GUEST_ROW: Trustee = Trustee {
        principal: GUEST,
        external_guest: true,
        ..OWNER_ROW
    };
    const CONTROL: Ace = Ace {
        principal: OWNER,
        right: Admin,
        effect: Effect::Allow,
        inheritable: true,
    };
    const OTHER_ADMIN: Ace = Ace {
        principal: MEMBER,
        ..CONTROL
    };
    const READ: Ace = Ace {
        right: ReadItems,
        ..OTHER_ADMIN
    };
    const VISITOR: Ace = Ace {
        principal: GUEST,
        ..READ
    };
    const ROOT: FolderAcl<'static> = FolderAcl {
        folder: TARGET,
        parent_id: None,
        system: false,
        entries: &[CONTROL],
    };
    const PARENT: FolderAcl<'static> = FolderAcl {
        folder: Folder {
            folder_id: 29,
            ..TARGET
        },
        ..ROOT
    };
    const CHILD: FolderAcl<'static> = FolderAcl {
        parent_id: Some(29),
        ..ROOT
    };

    fn snapshot() -> Snapshot<'static> {
        Snapshot {
            scope: Scope {
                target: TARGET,
                owner: OWNER,
            },
            path: &[ROOT],
            policy: POLICY,
            trustees: &[OWNER_ROW, MEMBER_ROW, GUEST_ROW],
        }
    }

    fn check(live: &Snapshot<'_>, proposed: &[Ace]) -> Result<(), Denial> {
        validate_replacement(ACTOR, TARGET, Some(live), proposed, 99)
    }

    #[test]
    fn only_live_direct_authority_can_see_policy_diagnostics() {
        let mut live = snapshot();
        live.policy.max_depth = 0;
        assert_eq!(check(&live, &[]), Err(InvalidPolicy));
        for actor in [
            Actor {
                active: false,
                ..ACTOR
            },
            Actor {
                is_guest: true,
                ..ACTOR
            },
            Actor {
                impersonated: true,
                ..ACTOR
            },
            Actor {
                agent: true,
                ..ACTOR
            },
            Actor {
                principal: MEMBER,
                ..ACTOR
            },
            Actor {
                principal: Principal {
                    tenant_id: 9,
                    ..OWNER
                },
                ..ACTOR
            },
            Actor {
                principal: Principal {
                    actor_id: 0,
                    ..OWNER
                },
                ..ACTOR
            },
        ] {
            assert_eq!(
                validate_replacement(actor, TARGET, Some(&live), &[OTHER_ADMIN], 99),
                Err(Forbidden)
            );
        }
        for now in [-1, 100, i64::MAX] {
            assert_eq!(
                validate_replacement(ACTOR, TARGET, Some(&live), &[], now),
                Err(Forbidden)
            );
        }
        assert_eq!(
            validate_replacement(ACTOR, TARGET, None, &[], 99),
            Err(Forbidden)
        );
    }

    #[test]
    fn directory_guest_cannot_use_even_an_existing_admin_ace() {
        let guest_admin = Ace {
            right: Admin,
            ..VISITOR
        };
        let entries = [CONTROL, guest_admin];
        let path = [FolderAcl {
            entries: &entries,
            ..ROOT
        }];
        let live = Snapshot {
            path: &path,
            policy: Policy {
                max_depth: 0,
                ..POLICY
            },
            ..snapshot()
        };
        let actor = Actor {
            principal: GUEST,
            ..ACTOR
        };
        let result = validate_replacement(actor, TARGET, Some(&live), &[], 99);
        assert_eq!(result, Err(Forbidden));
        assert_eq!(format!("{result:?}"), "Err(Forbidden)");
    }

    #[test]
    fn target_and_all_snapshot_evidence_must_match() {
        let mut live = snapshot();
        for target in [
            Folder {
                tenant_id: 9,
                ..TARGET
            },
            Folder {
                mailbox_id: 21,
                ..TARGET
            },
            Folder {
                folder_id: 31,
                ..TARGET
            },
            Folder {
                folder_id: 0,
                ..TARGET
            },
        ] {
            assert_eq!(
                validate_replacement(ACTOR, target, Some(&live), &[], 99),
                Err(Forbidden)
            );
        }
        live.path = &[CHILD];
        assert_eq!(check(&live, &[]), Err(Forbidden));
        live.path = &[PARENT, ROOT];
        assert_eq!(check(&live, &[]), Err(Forbidden));
        live.path = &[ROOT];
        live.policy.tenant_id = 9;
        assert_eq!(check(&live, &[]), Err(Forbidden));
    }

    #[test]
    fn denies_override_current_admin_in_both_orders_and_across_levels() {
        let deny = Ace {
            effect: Effect::Deny,
            ..OTHER_ADMIN
        };
        let actor = Actor {
            principal: MEMBER,
            ..ACTOR
        };
        let attempt = |parent: &[Ace], child: &[Ace]| {
            let path = [
                FolderAcl {
                    entries: parent,
                    ..PARENT
                },
                FolderAcl {
                    entries: child,
                    ..CHILD
                },
            ];
            let live = Snapshot {
                path: &path,
                ..snapshot()
            };
            validate_replacement(actor, TARGET, Some(&live), &[CONTROL], 99)
        };
        assert_eq!(attempt(&[OTHER_ADMIN], &[]), Ok(()));
        assert_eq!(attempt(&[OTHER_ADMIN], &[deny]), Err(Forbidden));
        assert_eq!(attempt(&[deny], &[OTHER_ADMIN]), Err(Forbidden));
        assert_eq!(attempt(&[], &[deny, OTHER_ADMIN]), Err(Forbidden));
        assert_eq!(attempt(&[], &[OTHER_ADMIN, deny]), Err(Forbidden));
        assert_eq!(
            attempt(
                &[Ace {
                    inheritable: false,
                    ..deny
                }],
                &[OTHER_ADMIN]
            ),
            Ok(())
        );
        assert_eq!(attempt(&[READ], &[]), Err(Forbidden));
    }

    #[test]
    fn owner_needs_uncontested_direct_admin_even_on_ordinary_folders() {
        let live = Snapshot {
            path: &[PARENT, CHILD],
            ..snapshot()
        };
        let deny = Ace {
            effect: Effect::Deny,
            ..CONTROL
        };
        assert_eq!(check(&live, &[]), Err(OwnerLockout));
        assert_eq!(check(&live, &[OTHER_ADMIN]), Err(OwnerLockout));
        assert_eq!(check(&live, &[deny, CONTROL]), Err(OwnerLockout));
        assert_eq!(check(&live, &[CONTROL, deny]), Err(OwnerLockout));
        assert_eq!(
            check(
                &live,
                &[
                    CONTROL,
                    Ace {
                        right: ReadItems,
                        ..deny
                    }
                ]
            ),
            Ok(())
        );

        let parent = [deny, OTHER_ADMIN];
        let path = [
            FolderAcl {
                entries: &parent,
                ..PARENT
            },
            CHILD,
        ];
        let live = Snapshot {
            path: &path,
            ..snapshot()
        };
        let actor = Actor {
            principal: MEMBER,
            ..ACTOR
        };
        assert_eq!(
            validate_replacement(actor, TARGET, Some(&live), &[CONTROL], 99),
            Err(OwnerLockout)
        );
    }

    #[test]
    fn count_all_stored_aces_per_folder_and_include_the_root_in_depth() {
        let deny = Ace {
            effect: Effect::Deny,
            ..READ
        };
        let entries = [CONTROL, READ, READ, deny];
        let path = [
            FolderAcl {
                entries: &entries,
                ..PARENT
            },
            CHILD,
        ];
        let mut live = Snapshot {
            path: &path,
            ..snapshot()
        };
        assert_eq!(check(&live, &entries), Ok(()));
        assert_eq!(check(&live, &[CONTROL; 5]), Err(AceLimit));
        live.policy.max_aces_per_folder = 3;
        assert_eq!(check(&live, &[CONTROL]), Err(AceLimit));
        live.policy.max_depth = 1;
        assert_eq!(check(&live, &[CONTROL]), Err(DepthExceeded));
    }

    #[test]
    fn tenant_quota_unions_other_mailboxes_with_replacement_only() {
        let mut live = snapshot();
        live.policy.max_delegates_per_tenant = 1;
        live.path = &[FolderAcl {
            entries: &[CONTROL, READ],
            ..ROOT
        }];
        assert_eq!(check(&live, &[CONTROL, VISITOR]), Ok(()));
        live.trustees = &[
            OWNER_ROW,
            Trustee {
                delegate_elsewhere: true,
                ..MEMBER_ROW
            },
            GUEST_ROW,
        ];
        assert_eq!(check(&live, &[CONTROL, READ, READ, OTHER_ADMIN]), Ok(()));
        assert_eq!(check(&live, &[CONTROL, VISITOR]), Err(DelegateLimit));
        let deny = Ace {
            effect: Effect::Deny,
            ..VISITOR
        };
        assert_eq!(check(&live, &[CONTROL, deny]), Ok(()));
        assert_eq!(check(&live, &[CONTROL, deny, VISITOR]), Err(DelegateLimit));
        live.trustees = &[OWNER_ROW, MEMBER_ROW, GUEST_ROW];
        live.policy.max_delegates_per_tenant = 0;
        assert_eq!(check(&live, &[CONTROL]), Ok(()));
        assert_eq!(check(&live, &[CONTROL, READ]), Err(DelegateLimit));
    }

    #[test]
    fn guest_ceiling_checks_inherited_and_shadowed_grants() {
        for right in [Admin, DeleteItems] {
            let grant = Ace { right, ..VISITOR };
            let deny = Ace {
                effect: Effect::Deny,
                ..grant
            };
            assert_eq!(check(&snapshot(), &[CONTROL, deny]), Ok(()));
            assert_eq!(check(&snapshot(), &[CONTROL, deny, grant]), Err(GuestRight));
            let entries = [grant];
            let path = [
                FolderAcl {
                    entries: &entries,
                    ..PARENT
                },
                CHILD,
            ];
            let live = Snapshot {
                path: &path,
                ..snapshot()
            };
            assert_eq!(check(&live, &[CONTROL]), Err(GuestRight));
        }
        let path = [
            FolderAcl {
                entries: &[VISITOR],
                ..PARENT
            },
            CHILD,
        ];
        let mut live = Snapshot {
            path: &path,
            ..snapshot()
        };
        assert_eq!(check(&live, &[CONTROL, VISITOR, VISITOR]), Ok(()));
        live.policy.max_guests_per_folder = 0;
        assert_eq!(check(&live, &[CONTROL]), Err(GuestLimit));
    }

    #[test]
    fn missing_ambiguous_or_cross_tenant_directory_data_fails_closed() {
        let foreign = Principal {
            tenant_id: 9,
            ..MEMBER
        };
        let mut live = snapshot();
        assert_eq!(
            check(
                &live,
                &[
                    CONTROL,
                    Ace {
                        principal: foreign,
                        ..READ
                    }
                ]
            ),
            Err(Forbidden)
        );
        for trustees in [
            &[OWNER_ROW, MEMBER_ROW][..],
            &[
                OWNER_ROW,
                GUEST_ROW,
                Trustee {
                    external_guest: false,
                    ..GUEST_ROW
                },
            ],
            &[
                OWNER_ROW,
                GUEST_ROW,
                Trustee {
                    principal: foreign,
                    ..MEMBER_ROW
                },
            ],
            &[
                Trustee {
                    external_guest: true,
                    ..OWNER_ROW
                },
                GUEST_ROW,
            ],
        ] {
            live.trustees = trustees;
            assert_eq!(check(&live, &[CONTROL, VISITOR]), Err(Forbidden));
        }
    }

    #[test]
    fn out_of_range_limits_are_rejected_without_clamping() {
        for policy in [
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_aces_per_folder: 0,
                ..POLICY
            },
            Policy {
                max_aces_per_folder: MAX_ACES_PER_FOLDER + 1,
                ..POLICY
            },
            Policy {
                max_delegates_per_tenant: usize::MAX,
                ..POLICY
            },
            Policy {
                max_guests_per_folder: usize::MAX,
                ..POLICY
            },
        ] {
            let live = Snapshot {
                policy,
                ..snapshot()
            };
            assert_eq!(check(&live, &[CONTROL]), Err(InvalidPolicy));
        }
    }
}
