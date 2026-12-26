//! Public Folder preflight for one operation. Resolve the eligible actor from
//! authentication and the complete ACL path, policy and direct usage from the
//! same live snapshot. Recheck under lock at commit, including on retries.
//! This check reserves no capacity and grants no item or retention override.
#![forbid(unsafe_code)]

use crate::folder_acl_inherit_guard::{self as acl, Folder, FolderAcl, Principal, Right, Scope};

/// Byte thresholds are inclusive. Count limits are the largest permitted totals.
#[derive(Clone, Copy)]
pub struct Policy {
    pub folder: Folder,
    pub issue_warning: u64,
    pub prohibit_post: u64,
    pub max_bytes: u64,
    pub max_items: u64,
    pub max_children: u64,
    /// The root is level one. The ACL path bound also applies.
    pub max_depth: usize,
}

#[derive(Clone, Copy)]
pub struct Usage {
    pub folder: Folder,
    pub used_bytes: u64,
    pub item_count: u64,
    pub child_count: u64,
}

/// Classify the actual write on the server. A post always adds one item,
/// even with an empty payload. Cleanup cannot request growth or claim credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Post { bytes: u64 },
    CreateSubfolder,
    DeleteOrCleanup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Warn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Covers missing, malformed, foreign and unauthorized targets alike.
    Denied,
    InvalidPolicy,
    Overflow,
    DepthLimit,
    ChildLimit,
    ItemLimit,
    ProhibitPost,
    ByteLimit,
}

/// Supply None for an inactive or unverified actor. For subfolder creation,
/// the target is the parent. A folder ACL admin grant confers no content rights.
pub fn evaluate(
    scope: Scope,
    eligible_actor: Option<Principal>,
    path: &[FolderAcl<'_>],
    policy: Policy,
    usage: Usage,
    operation: Operation,
) -> Result<Decision, Error> {
    let actor = eligible_actor.ok_or(Error::Denied)?;
    if actor.actor_id <= 0
        || actor.tenant_id <= 0
        || actor.tenant_id != scope.target.tenant_id
        || policy.folder != scope.target
        || usage.folder != scope.target
    {
        return Err(Error::Denied);
    }
    let right = match operation {
        Operation::Post { .. } => Right::CreateItems,
        Operation::CreateSubfolder => Right::CreateSubfolder,
        Operation::DeleteOrCleanup => Right::DeleteItems,
    };
    acl::evaluate(scope, path, actor, right).map_err(|_| Error::Denied)?;

    if policy.issue_warning > policy.prohibit_post
        || policy.prohibit_post > policy.max_bytes
        || !(1..=acl::MAX_DEPTH).contains(&policy.max_depth)
    {
        return Err(Error::InvalidPolicy);
    }

    match operation {
        Operation::DeleteOrCleanup => Ok(Decision::Allow),
        Operation::CreateSubfolder => {
            let depth = path.len().checked_add(1).ok_or(Error::Overflow)?;
            let children = usage.child_count.checked_add(1).ok_or(Error::Overflow)?;
            if depth > policy.max_depth {
                return Err(Error::DepthLimit);
            }
            if children > policy.max_children {
                return Err(Error::ChildLimit);
            }
            // Descendants own their content. An empty child adds no parent item.
            Ok(Decision::Allow)
        }
        Operation::Post { bytes } => {
            let items = usage.item_count.checked_add(1).ok_or(Error::Overflow)?;
            let total = usage.used_bytes.checked_add(bytes).ok_or(Error::Overflow)?;
            if path.len() > policy.max_depth {
                return Err(Error::DepthLimit);
            }
            if items > policy.max_items {
                return Err(Error::ItemLimit);
            }
            if total >= policy.max_bytes {
                return Err(Error::ByteLimit);
            }
            if total >= policy.prohibit_post {
                return Err(Error::ProhibitPost);
            }
            if total >= policy.issue_warning {
                Ok(Decision::Warn)
            } else {
                Ok(Decision::Allow)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acl::{Ace, Effect};
    use Decision::{Allow, Warn};
    use Operation::{CreateSubfolder, DeleteOrCleanup, Post};

    const USER: Principal = Principal {
        tenant_id: 1,
        actor_id: 2,
    };
    const TARGET: Folder = Folder {
        tenant_id: 1,
        mailbox_id: 3,
        folder_id: 4,
    };
    const SCOPE: Scope = Scope {
        target: TARGET,
        owner: Principal {
            actor_id: 5,
            ..USER
        },
    };
    const POLICY: Policy = Policy {
        folder: TARGET,
        issue_warning: 80,
        prohibit_post: 90,
        max_bytes: 100,
        max_items: 10,
        max_children: 3,
        max_depth: 2,
    };
    const USAGE: Usage = Usage {
        folder: TARGET,
        used_bytes: 70,
        item_count: 9,
        child_count: 2,
    };

    const fn grant(right: Right) -> Ace {
        Ace {
            principal: USER,
            right,
            effect: Effect::Allow,
            inheritable: true,
        }
    }

    const RIGHTS: &[Ace] = &[
        grant(Right::CreateItems),
        grant(Right::CreateSubfolder),
        grant(Right::DeleteItems),
    ];

    fn root(entries: &[Ace]) -> FolderAcl<'_> {
        FolderAcl {
            folder: TARGET,
            parent_id: None,
            system: false,
            entries,
        }
    }

    fn check(policy: Policy, usage: Usage, operation: Operation) -> Result<Decision, Error> {
        evaluate(SCOPE, Some(USER), &[root(RIGHTS)], policy, usage, operation)
    }

    #[test]
    fn actor_and_all_folder_keys_must_match_before_diagnostics() {
        let invalid = Policy {
            issue_warning: 91,
            ..POLICY
        };
        let path = [root(RIGHTS)];
        let post = Post { bytes: u64::MAX };
        for actor in [
            None,
            Some(Principal {
                actor_id: 0,
                ..USER
            }),
            Some(Principal {
                tenant_id: 6,
                ..USER
            }),
            Some(SCOPE.owner),
        ] {
            assert_eq!(
                evaluate(SCOPE, actor, &path, invalid, USAGE, post),
                Err(Error::Denied)
            );
        }
        for folder in [
            Folder {
                tenant_id: 6,
                ..TARGET
            },
            Folder {
                mailbox_id: 6,
                ..TARGET
            },
            Folder {
                folder_id: 6,
                ..TARGET
            },
        ] {
            assert_eq!(
                check(Policy { folder, ..invalid }, USAGE, post),
                Err(Error::Denied)
            );
            assert_eq!(
                check(invalid, Usage { folder, ..USAGE }, post),
                Err(Error::Denied)
            );
            let foreign = FolderAcl {
                folder,
                ..root(RIGHTS)
            };
            assert_eq!(
                evaluate(SCOPE, Some(USER), &[foreign], invalid, USAGE, post),
                Err(Error::Denied)
            );
        }
    }

    #[test]
    fn only_the_exact_right_allows_each_operation() {
        let operations = [
            (Post { bytes: 0 }, Right::CreateItems),
            (CreateSubfolder, Right::CreateSubfolder),
            (DeleteOrCleanup, Right::DeleteItems),
        ];
        for (operation, required) in operations {
            for right in [
                Right::Admin,
                Right::ViewFolder,
                Right::CreateItems,
                Right::CreateSubfolder,
                Right::DeleteItems,
            ] {
                let entries = [grant(right)];
                let expected = if right == required {
                    Ok(Allow)
                } else {
                    Err(Error::Denied)
                };
                assert_eq!(
                    evaluate(
                        SCOPE,
                        Some(USER),
                        &[root(&entries)],
                        POLICY,
                        USAGE,
                        operation
                    ),
                    expected
                );
            }
        }
    }

    #[test]
    fn depth_uses_the_verified_path_and_inherited_deny_masks_limits() {
        let parent = FolderAcl {
            folder: Folder {
                folder_id: 6,
                ..TARGET
            },
            ..root(RIGHTS)
        };
        let child = FolderAcl {
            parent_id: Some(6),
            ..root(&[])
        };
        let create = |path: &[FolderAcl<'_>]| {
            evaluate(SCOPE, Some(USER), path, POLICY, USAGE, CreateSubfolder)
        };
        assert_eq!(create(&[root(RIGHTS)]), Ok(Allow));
        assert_eq!(create(&[parent, child]), Err(Error::DepthLimit));
        assert_eq!(create(&[]), Err(Error::Denied));
        assert_eq!(create(&[child]), Err(Error::Denied));

        let deny = [Ace {
            effect: Effect::Deny,
            ..grant(Right::CreateSubfolder)
        }];
        let denied = FolderAcl {
            entries: &deny,
            ..parent
        };
        let local = FolderAcl {
            entries: RIGHTS,
            ..child
        };
        assert_eq!(create(&[denied, local]), Err(Error::Denied));

        let reduced = Policy {
            max_depth: 1,
            ..POLICY
        };
        let evaluate_child = |op| evaluate(SCOPE, Some(USER), &[parent, child], reduced, USAGE, op);
        assert_eq!(evaluate_child(Post { bytes: 0 }), Err(Error::DepthLimit));
        assert_eq!(evaluate_child(DeleteOrCleanup), Ok(Allow));
    }

    #[test]
    fn malformed_policy_fails_closed_even_for_cleanup() {
        for policy in [
            Policy {
                issue_warning: 91,
                ..POLICY
            },
            Policy {
                prohibit_post: 101,
                ..POLICY
            },
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                check(policy, USAGE, DeleteOrCleanup),
                Err(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn projected_bytes_apply_inclusive_thresholds_strongest_first() {
        for (bytes, expected) in [
            (9, Ok(Allow)),
            (10, Ok(Warn)),
            (19, Ok(Warn)),
            (20, Err(Error::ProhibitPost)),
            (29, Err(Error::ProhibitPost)),
            (30, Err(Error::ByteLimit)),
            (31, Err(Error::ByteLimit)),
            (u64::MAX, Err(Error::Overflow)),
        ] {
            assert_eq!(check(POLICY, USAGE, Post { bytes }), expected);
        }
        let tied = Policy {
            issue_warning: 90,
            ..POLICY
        };
        assert_eq!(
            check(tied, USAGE, Post { bytes: 20 }),
            Err(Error::ProhibitPost)
        );
        let all_tied = Policy {
            max_bytes: 90,
            ..tied
        };
        assert_eq!(
            check(all_tied, USAGE, Post { bytes: 20 }),
            Err(Error::ByteLimit)
        );
    }

    #[test]
    fn empty_posts_and_subfolders_consume_independent_count_limits() {
        let empty = Post { bytes: 0 };
        let items_full = Usage {
            item_count: POLICY.max_items,
            ..USAGE
        };
        let children_full = Usage {
            child_count: POLICY.max_children,
            ..USAGE
        };
        assert_eq!(check(POLICY, items_full, empty), Err(Error::ItemLimit));
        assert_eq!(check(POLICY, items_full, CreateSubfolder), Ok(Allow));
        assert_eq!(check(POLICY, children_full, empty), Ok(Allow));
        assert_eq!(
            check(POLICY, children_full, CreateSubfolder),
            Err(Error::ChildLimit)
        );
        let blocked = Usage {
            used_bytes: POLICY.prohibit_post,
            ..USAGE
        };
        assert_eq!(check(POLICY, blocked, empty), Err(Error::ProhibitPost));
    }

    #[test]
    fn only_cleanup_can_proceed_with_exhausted_counters() {
        let full = Usage {
            used_bytes: u64::MAX,
            item_count: u64::MAX,
            child_count: u64::MAX,
            ..USAGE
        };
        assert_eq!(check(POLICY, full, Post { bytes: 0 }), Err(Error::Overflow));
        assert_eq!(check(POLICY, full, CreateSubfolder), Err(Error::Overflow));
        assert_eq!(check(POLICY, full, DeleteOrCleanup), Ok(Allow));
        assert_eq!(
            evaluate(
                SCOPE,
                Some(USER),
                &[root(&[])],
                POLICY,
                full,
                DeleteOrCleanup
            ),
            Err(Error::Denied)
        );
    }
}
