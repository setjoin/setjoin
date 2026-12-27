//! Read-only preflight for one ordered SCIM group PATCH. The caller supplies
//! a live, group-specific grant and a complete, consistent tenant snapshot.
//! Recheck under the writer's transaction and source generation fence before
//! applying the same steps. A successful preflight grants no write authority.
#![forbid(unsafe_code)]

use crate::scim::patch::GroupStep;
use std::collections::{HashMap, HashSet};

pub const MAX_PATCH_OPS: usize = 100;
pub const MAX_GROUP_MEMBERS: usize = 10_000;
pub const MAX_TENANT_MEMBERSHIPS: usize = 100_000;
/// Counts all supplied values, including removals and superseded replacements.
pub const MAX_PATCH_VALUES: usize = 20_000;
pub const MAX_DIRECTORY_ENTRIES: usize = 200_000;
pub const MAX_ID_BYTES: usize = 256;
pub const MAX_NAME_BYTES: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub scim_client_id: i64,
    pub group_id: i64,
}

impl Scope {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.scim_client_id > 0 && self.group_id > 0
    }
}

/// From authenticated source and access policy evidence only.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub can_patch_group: bool,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub patch_ops: usize,
    pub group_members: usize,
    /// Direct links summed across all groups and clients in this tenant.
    pub tenant_memberships: usize,
}

/// Directory classification, independent of the mutable display name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Ordinary,
    BreakGlass,
    SuperAdmin,
}

#[derive(Clone, Copy)]
pub struct Group<'a> {
    pub scope: Scope,
    pub external_id: &'a str,
    pub protection: Protection,
    pub members: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct User<'a> {
    pub tenant_id: i64,
    pub external_id: &'a str,
}

/// External IDs must resolve unambiguously across users and groups. Include
/// every group exactly once and authoritative user rows for all references.
/// Never infer a user from an unresolved group or a request's member type.
pub struct TenantSnapshot<'a> {
    pub target: Group<'a>,
    pub other_groups: &'a [Group<'a>],
    pub users: &'a [User<'a>],
}

impl<'a> TenantSnapshot<'a> {
    fn groups(&self) -> impl Iterator<Item = Group<'a>> + '_ {
        std::iter::once(self.target).chain(self.other_groups.iter().copied())
    }

    fn group_count(&self) -> Result<usize, Denial> {
        self.other_groups
            .len()
            .checked_add(1)
            .ok_or(Denial::Capacity)
    }

    fn entry_count(&self) -> Result<usize, Denial> {
        self.group_count()?
            .checked_add(self.users.len())
            .ok_or(Denial::Capacity)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    ScopeDenied,
    ProtectedGroup,
    InvalidLimits,
    InvalidPatch,
    InvalidSnapshot,
    DuplicateMember,
    UnresolvedMember,
    Cycle,
    BatchLimit,
    GroupLimit,
    TenantLimit,
    Capacity,
}

fn clean(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && text.trim() == text
        && !text.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
}

fn valid_id(id: &str) -> bool {
    clean(id, MAX_ID_BYTES) && !id.chars().any(char::is_whitespace)
}

/// Validate raw cardinalities before allocating or resolving any member.
/// An empty replacement clears the group. Empty add/remove is ambiguous.
fn check_batch(steps: &[GroupStep], limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_PATCH_OPS).contains(&limits.patch_ops)
        || !(1..=MAX_GROUP_MEMBERS).contains(&limits.group_members)
        || !(1..=MAX_TENANT_MEMBERSHIPS).contains(&limits.tenant_memberships)
        || limits.group_members > limits.tenant_memberships
    {
        return Err(Denial::InvalidLimits);
    }
    if steps.is_empty() {
        return Err(Denial::InvalidPatch);
    }
    if steps.len() > limits.patch_ops {
        return Err(Denial::BatchLimit);
    }
    let mut count = 0usize;
    for step in steps {
        let ids = match step {
            GroupStep::Rename(name) => {
                if !clean(name, MAX_NAME_BYTES) {
                    return Err(Denial::InvalidPatch);
                }
                continue;
            }
            GroupStep::Add(ids) | GroupStep::Remove(ids) if ids.is_empty() => {
                return Err(Denial::InvalidPatch);
            }
            GroupStep::Add(ids) | GroupStep::Remove(ids) | GroupStep::Replace(ids) => ids,
        };
        count = count.checked_add(ids.len()).ok_or(Denial::BatchLimit)?;
        if count > MAX_PATCH_VALUES {
            return Err(Denial::BatchLimit);
        }
        if ids.len() > limits.group_members {
            return Err(Denial::GroupLimit);
        }
    }
    let mut seen = HashSet::new();
    seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
    for step in steps {
        if let GroupStep::Add(ids) | GroupStep::Remove(ids) | GroupStep::Replace(ids) = step {
            for id in ids {
                if !valid_id(id) {
                    return Err(Denial::InvalidPatch);
                }
                if !seen.insert(id) {
                    return Err(Denial::DuplicateMember);
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Node<'a> {
    User,
    Unvisited(&'a [&'a str]),
    Visiting,
    Done { reaches_target: bool },
}

type Directory<'a> = HashMap<&'a str, Node<'a>>;

/// A valid add/remove must change the count by exactly the supplied length.
/// Check every intermediate size before learning whether any ID exists.
fn check_sizes(
    snapshot: &TenantSnapshot<'_>,
    steps: &[GroupStep],
    limits: Limits,
) -> Result<(), Denial> {
    if snapshot.entry_count()? > MAX_DIRECTORY_ENTRIES {
        return Err(Denial::Capacity);
    }

    let tenant = snapshot.target.scope.tenant_id;
    let mut total = 0usize;
    for group in snapshot.groups() {
        if !group.scope.valid() || group.scope.tenant_id != tenant {
            return Err(Denial::ScopeDenied);
        }
        if group.members.len() > limits.group_members {
            return Err(Denial::GroupLimit);
        }
        total = total
            .checked_add(group.members.len())
            .ok_or(Denial::TenantLimit)?;
        if total > limits.tenant_memberships {
            return Err(Denial::TenantLimit);
        }
    }
    if snapshot.users.iter().any(|user| user.tenant_id != tenant) {
        return Err(Denial::ScopeDenied);
    }

    let mut size = snapshot.target.members.len();
    let others = total.checked_sub(size).ok_or(Denial::InvalidSnapshot)?;
    for step in steps {
        size = match step {
            GroupStep::Rename(_) => continue,
            GroupStep::Replace(ids) => ids.len(),
            GroupStep::Add(ids) => size.checked_add(ids.len()).ok_or(Denial::GroupLimit)?,
            GroupStep::Remove(ids) => size
                .checked_sub(ids.len())
                .ok_or(Denial::UnresolvedMember)?,
        };
        if size > limits.group_members {
            return Err(Denial::GroupLimit);
        }
        if others.checked_add(size).ok_or(Denial::TenantLimit)? > limits.tenant_memberships {
            return Err(Denial::TenantLimit);
        }
    }
    Ok(())
}

fn index_snapshot<'a>(snapshot: &TenantSnapshot<'a>) -> Result<Directory<'a>, Denial> {
    let mut directory = HashMap::new();
    directory
        .try_reserve(snapshot.entry_count()?)
        .map_err(|_| Denial::Capacity)?;
    let mut groups = HashSet::new();
    groups
        .try_reserve(snapshot.group_count()?)
        .map_err(|_| Denial::Capacity)?;
    for group in snapshot.groups() {
        if !valid_id(group.external_id)
            || !groups.insert(group.scope.group_id)
            || directory
                .insert(group.external_id, Node::Unvisited(group.members))
                .is_some()
        {
            return Err(Denial::InvalidSnapshot);
        }
        let mut members = HashSet::new();
        members
            .try_reserve(group.members.len())
            .map_err(|_| Denial::Capacity)?;
        for &id in group.members {
            if !valid_id(id) || !members.insert(id) {
                return Err(Denial::InvalidSnapshot);
            }
        }
    }
    for user in snapshot.users {
        if !valid_id(user.external_id) || directory.insert(user.external_id, Node::User).is_some() {
            return Err(Denial::InvalidSnapshot);
        }
    }
    Ok(directory)
}

/// Iterative postorder marks every group that already contains the target.
/// Only the target's outgoing edges can change, so this ancestor set remains
/// valid for every step. A shared descendant in a DAG is safe to revisit.
fn mark_ancestors(
    snapshot: &TenantSnapshot<'_>,
    directory: &mut Directory<'_>,
) -> Result<(), Denial> {
    let target = snapshot.target.external_id;
    let mut stack = Vec::new();
    stack
        .try_reserve(snapshot.group_count()?)
        .map_err(|_| Denial::Capacity)?;
    for group in snapshot.groups() {
        let root = group.external_id;
        if let Some(node @ Node::Unvisited(_)) = directory.get_mut(root) {
            *node = Node::Visiting;
            stack.push((root, group.members.iter(), root == target));
        }
        while let Some((id, children, reaches)) = stack.last_mut() {
            if let Some(&child) = children.next() {
                let node = directory.get_mut(child).ok_or(Denial::UnresolvedMember)?;
                match *node {
                    Node::User => {}
                    Node::Visiting => return Err(Denial::Cycle),
                    Node::Done { reaches_target } => *reaches |= reaches_target,
                    Node::Unvisited(members) => {
                        *node = Node::Visiting;
                        stack.push((child, members.iter(), child == target));
                    }
                }
            } else {
                let reaches_target = *reaches;
                *directory.get_mut(*id).ok_or(Denial::InvalidSnapshot)? =
                    Node::Done { reaches_target };
                stack.pop();
                if let Some((_, _, parent)) = stack.last_mut() {
                    *parent |= reaches_target;
                }
            }
        }
        if group.protection != Protection::Ordinary
            && matches!(
                directory.get(root),
                Some(Node::Done {
                    reaches_target: true
                })
            )
        {
            return Err(Denial::ProtectedGroup);
        }
    }
    Ok(())
}

/// Validate all steps in order without writing or exposing a partial result.
/// IDs are opaque, case-sensitive SCIM values. Each may appear once per batch.
pub fn validate_patch(
    grant: Grant,
    requested: Scope,
    snapshot: &TenantSnapshot<'_>,
    steps: &[GroupStep],
    limits: Limits,
) -> Result<(), Denial> {
    if !grant.can_patch_group
        || !requested.valid()
        || grant.scope != requested
        || snapshot.target.scope != requested
    {
        return Err(Denial::ScopeDenied);
    }
    if snapshot.target.protection != Protection::Ordinary {
        return Err(Denial::ProtectedGroup);
    }
    check_batch(steps, limits)?;
    check_sizes(snapshot, steps, limits)?;
    let mut directory = index_snapshot(snapshot)?;
    mark_ancestors(snapshot, &mut directory)?;

    let mut current = HashSet::new();
    current
        .try_reserve(snapshot.target.members.len())
        .map_err(|_| Denial::Capacity)?;
    current.extend(snapshot.target.members.iter().copied());
    for step in steps {
        let ids = match step {
            GroupStep::Rename(_) => continue,
            GroupStep::Replace(ids) => {
                current.clear();
                ids
            }
            GroupStep::Add(ids) | GroupStep::Remove(ids) => ids,
        };
        let removing = matches!(step, GroupStep::Remove(_));
        if !removing {
            current
                .try_reserve(ids.len())
                .map_err(|_| Denial::Capacity)?;
        }
        for id in ids {
            match directory.get(id.as_str()) {
                Some(
                    Node::User
                    | Node::Done {
                        reaches_target: false,
                    },
                ) => {}
                Some(Node::Done {
                    reaches_target: true,
                }) => return Err(Denial::Cycle),
                _ => return Err(Denial::UnresolvedMember),
            }
            if removing {
                if !current.remove(id.as_str()) {
                    return Err(Denial::UnresolvedMember);
                }
            } else if !current.insert(id.as_str()) {
                return Err(Denial::DuplicateMember);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use GroupStep::{Add, Remove, Rename, Replace};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        scim_client_id: 2,
        group_id: 3,
    };
    const GRANT: Grant = Grant {
        scope: SCOPE,
        can_patch_group: true,
    };
    const LIMITS: Limits = Limits {
        patch_ops: 3,
        group_members: 3,
        tenant_memberships: 4,
    };

    fn group<'a>(id: i64, external_id: &'a str, members: &'a [&'a str]) -> Group<'a> {
        Group {
            scope: Scope {
                group_id: id,
                ..SCOPE
            },
            external_id,
            protection: Protection::Ordinary,
            members,
        }
    }

    const fn user(external_id: &str) -> User<'_> {
        User {
            tenant_id: SCOPE.tenant_id,
            external_id,
        }
    }

    fn snapshot() -> TenantSnapshot<'static> {
        const USERS: &[User<'static>] = &[user("a"), user("b"), user("c"), user("d")];
        TenantSnapshot {
            target: group(3, "target", &["a"]),
            other_groups: &[],
            users: USERS,
        }
    }

    fn check(snapshot: &TenantSnapshot<'_>, steps: &[GroupStep]) -> Result<(), Denial> {
        validate_patch(GRANT, SCOPE, snapshot, steps, LIMITS)
    }

    #[test]
    fn scope_and_eligibility_precede_policy_and_protection() {
        let mut data = snapshot();
        data.target.protection = Protection::SuperAdmin;
        let limits = Limits {
            patch_ops: 0,
            ..LIMITS
        };
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                scim_client_id: 9,
                ..SCOPE
            },
            Scope {
                group_id: 9,
                ..SCOPE
            },
        ] {
            assert_eq!(
                validate_patch(GRANT, scope, &data, &[], limits),
                Err(Denial::ScopeDenied)
            );
            let grant = Grant { scope, ..GRANT };
            assert_eq!(
                validate_patch(grant, SCOPE, &data, &[], limits),
                Err(Denial::ScopeDenied)
            );
            data.target.scope = scope;
            assert_eq!(check(&data, &[]), Err(Denial::ScopeDenied));
            data.target.scope = SCOPE;
        }
        let disabled = Grant {
            can_patch_group: false,
            ..GRANT
        };
        assert_eq!(
            validate_patch(disabled, SCOPE, &data, &[], limits),
            Err(Denial::ScopeDenied)
        );
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                scim_client_id: -1,
                ..SCOPE
            },
            Scope {
                group_id: 0,
                ..SCOPE
            },
        ] {
            data.target.scope = scope;
            let grant = Grant { scope, ..GRANT };
            assert_eq!(
                validate_patch(grant, scope, &data, &[], limits),
                Err(Denial::ScopeDenied)
            );
        }
    }

    #[test]
    fn protected_targets_and_their_nested_members_are_immutable() {
        for protection in [Protection::BreakGlass, Protection::SuperAdmin] {
            let mut data = snapshot();
            data.target.protection = protection;
            for step in [
                Add(vec!["b".into()]),
                Remove(vec!["a".into()]),
                Replace(vec![]),
                Rename("New".into()),
            ] {
                assert_eq!(check(&data, &[step]), Err(Denial::ProtectedGroup));
            }
            let groups = [
                Group {
                    protection,
                    ..group(4, "admin", &["middle"])
                },
                group(5, "middle", &["target"]),
            ];
            let data = TenantSnapshot {
                other_groups: &groups,
                ..snapshot()
            };
            assert_eq!(
                check(&data, &[Add(vec!["b".into()])]),
                Err(Denial::ProtectedGroup)
            );
        }
    }

    #[test]
    fn rejects_invalid_policy_without_clamping() {
        for limits in [
            Limits {
                patch_ops: 0,
                ..LIMITS
            },
            Limits {
                patch_ops: MAX_PATCH_OPS + 1,
                ..LIMITS
            },
            Limits {
                group_members: 0,
                ..LIMITS
            },
            Limits {
                group_members: MAX_GROUP_MEMBERS + 1,
                tenant_memberships: MAX_TENANT_MEMBERSHIPS,
                ..LIMITS
            },
            Limits {
                tenant_memberships: 0,
                ..LIMITS
            },
            Limits {
                tenant_memberships: usize::MAX,
                ..LIMITS
            },
            Limits {
                tenant_memberships: 2,
                ..LIMITS
            },
        ] {
            assert_eq!(
                validate_patch(GRANT, SCOPE, &snapshot(), &[Replace(vec![])], limits),
                Err(Denial::InvalidLimits)
            );
        }
    }

    #[test]
    fn patch_limits_count_operations_and_raw_values() {
        let data = snapshot();
        for steps in [vec![], vec![Add(vec![])], vec![Remove(vec![])]] {
            assert_eq!(check(&data, &steps), Err(Denial::InvalidPatch));
        }
        let steps = [
            Rename("New".into()),
            Replace(vec![]),
            Add(vec!["b".into()]),
            Remove(vec!["c".into()]),
        ];
        assert_eq!(check(&data, &steps), Err(Denial::BatchLimit));
        let limits = Limits {
            group_members: MAX_GROUP_MEMBERS,
            tenant_memberships: MAX_TENANT_MEMBERSHIPS,
            ..LIMITS
        };
        let steps = [
            Replace(vec!["a".into(); MAX_GROUP_MEMBERS]),
            Replace(vec!["b".into(); MAX_GROUP_MEMBERS]),
            Add(vec!["c".into()]),
        ];
        assert_eq!(
            validate_patch(GRANT, SCOPE, &data, &steps, limits),
            Err(Denial::BatchLimit)
        );
    }

    #[test]
    fn counts_each_intermediate_state_and_credits_only_the_target() {
        let groups = [group(4, "other", &["c", "d"])];
        let data = TenantSnapshot {
            other_groups: &groups,
            ..snapshot()
        };
        assert_eq!(
            check(
                &data,
                &[
                    Remove(vec!["a".into()]),
                    Add(vec!["b".into(), "c".into()]),
                    Rename("Team A".into())
                ]
            ),
            Ok(())
        );
        assert_eq!(
            check(&data, &[Add(vec!["b".into(), "c".into()]), Replace(vec![])]),
            Err(Denial::TenantLimit)
        );
        assert_eq!(
            check(&data, &[Replace(vec!["a".into(), "b".into()])]),
            Ok(())
        );
        assert_eq!(check(&data, &[Replace(vec![])]), Ok(()));
        assert_eq!(
            check(&snapshot(), &[Add(vec!["b".into(), "c".into()])]),
            Ok(())
        );
        assert_eq!(
            check(
                &snapshot(),
                &[
                    Add(vec!["b".into(), "c".into(), "d".into()]),
                    Replace(vec![])
                ]
            ),
            Err(Denial::GroupLimit)
        );
        assert_eq!(data.target.members, &["a"]);
    }

    #[test]
    fn size_denials_precede_member_resolution() {
        let data = TenantSnapshot {
            other_groups: &[group(4, "other", &["unresolved", "b"])],
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Add(vec!["x".into(), "y".into()])]),
            Err(Denial::TenantLimit)
        );
        assert_eq!(
            check(&data, &[Add(vec!["x".into(), "y".into(), "z".into()])]),
            Err(Denial::GroupLimit)
        );
    }

    #[test]
    fn long_chain_cannot_hide_a_back_edge() {
        let names: Vec<_> = (0..4096).map(|i| format!("group-{i}")).collect();
        let children: Vec<_> = names
            .iter()
            .skip(1)
            .map(|name| [name.as_str()])
            .chain(std::iter::once(["target"]))
            .collect();
        let groups: Vec<_> = (4_i64..)
            .zip(names.iter().zip(&children))
            .map(|(id, (name, members))| group(id, name, members))
            .collect();
        let data = TenantSnapshot {
            other_groups: &groups,
            ..snapshot()
        };
        let limits = Limits {
            tenant_memberships: MAX_TENANT_MEMBERSHIPS,
            ..LIMITS
        };
        let steps = [Add(vec!["group-0".into()])];
        assert_eq!(
            validate_patch(GRANT, SCOPE, &data, &steps, limits),
            Err(Denial::Cycle)
        );
    }

    #[test]
    fn duplicates_and_unresolved_members_deny_the_whole_batch() {
        let data = snapshot();
        for steps in [
            vec![Add(vec!["a".into()])],
            vec![Replace(vec!["a".into(), "a".into()])],
            vec![Add(vec!["b".into()]), Remove(vec!["b".into()])],
            vec![Remove(vec!["a".into()]), Replace(vec!["a".into()])],
        ] {
            assert_eq!(check(&data, &steps), Err(Denial::DuplicateMember));
        }
        for step in [
            Add(vec!["unknown".into()]),
            Remove(vec!["b".into()]),
            Replace(vec!["unknown".into()]),
        ] {
            assert_eq!(check(&data, &[step]), Err(Denial::UnresolvedMember));
        }
    }

    #[test]
    fn foreign_ownership_and_ambiguous_or_incomplete_snapshots_fail_closed() {
        let users = [
            user("a"),
            User {
                tenant_id: 2,
                ..user("b")
            },
        ];
        let data = TenantSnapshot {
            users: &users,
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Add(vec!["b".into()])]),
            Err(Denial::ScopeDenied)
        );
        let mut foreign = group(4, "foreign", &[]);
        foreign.scope.tenant_id = 2;
        let data = TenantSnapshot {
            other_groups: &[foreign],
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Replace(vec!["foreign".into()])]),
            Err(Denial::ScopeDenied)
        );
        for bad in [
            group(4, "a", &[]),
            group(3, "alias", &[]),
            group(4, "child", &["b", "b"]),
        ] {
            let data = TenantSnapshot {
                other_groups: &[bad],
                ..snapshot()
            };
            assert_eq!(
                check(&data, &[Replace(vec![])]),
                Err(Denial::InvalidSnapshot)
            );
        }
        let data = TenantSnapshot {
            other_groups: &[group(4, "child", &["missing"])],
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Replace(vec![])]),
            Err(Denial::UnresolvedMember)
        );
    }

    #[test]
    fn cycles_include_indirect_and_transient_edges_but_allow_shared_descendants() {
        let data = TenantSnapshot {
            other_groups: &[
                group(4, "ancestor", &["parent"]),
                group(5, "parent", &["target"]),
            ],
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Add(vec!["target".into()])]),
            Err(Denial::Cycle)
        );
        assert_eq!(
            check(&data, &[Replace(vec!["ancestor".into()]), Replace(vec![])]),
            Err(Denial::Cycle)
        );
        let data = TenantSnapshot {
            other_groups: &[group(4, "left", &["right"]), group(5, "right", &["left"])],
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Add(vec!["left".into()])]),
            Err(Denial::Cycle)
        );
        let data = TenantSnapshot {
            other_groups: &[
                group(4, "left", &["leaf"]),
                group(5, "right", &["leaf"]),
                group(6, "leaf", &[]),
            ],
            ..snapshot()
        };
        assert_eq!(
            check(&data, &[Replace(vec!["left".into(), "right".into()])]),
            Ok(())
        );
    }

    #[test]
    fn hygiene_applies_to_ids_and_names_and_errors_never_echo_inputs() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200e}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let value = format!("private{ch}value");
            for step in [Rename(value.clone()), Add(vec![value.clone()])] {
                assert_eq!(check(&snapshot(), &[step]), Err(Denial::InvalidPatch));
            }
            let data = TenantSnapshot {
                target: group(3, &value, &[]),
                ..snapshot()
            };
            assert_eq!(
                check(&data, &[Replace(vec![])]),
                Err(Denial::InvalidSnapshot)
            );
        }
        for step in [
            Rename(" ".into()),
            Rename("x".repeat(MAX_NAME_BYTES + 1)),
            Add(vec!["".into()]),
            Add(vec!["x".repeat(MAX_ID_BYTES + 1)]),
        ] {
            assert_eq!(check(&snapshot(), &[step]), Err(Denial::InvalidPatch));
        }
        let result = check(&snapshot(), &[Add(vec!["private-value".into()])]);
        assert_eq!(format!("{result:?}"), "Err(UnresolvedMember)");
    }
}
