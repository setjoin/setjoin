//! Expand AD group membership over a complete, authorized directory snapshot.
//! Obtain the viewer from the bound principal and the object IDs, canonical DNs
//! and edge tenants from the directory. A DN alone supplies no tenant evidence.
#![forbid(unsafe_code)]

pub use crate::dynamic_dl_eval::MAX_MEMBERS;
pub use crate::memberof_backlink_eval::{
    Scope, MAX_DEPTH, MAX_DN_BYTES, MAX_EDGES, MAX_OBJECTS, MAX_SEGMENT_BYTES,
};
use crate::schema_attr_validator::validate_dn;
use std::collections::{HashMap, HashSet};

pub const MAX_NODES: usize = MAX_OBJECTS;
pub const MAX_FAN_OUT: usize = 1_000;

/// Positive, inclusive ceilings. Depth counts groups on the longest path,
/// including the root. Nodes count distinct objects including the root and
/// individuals. Fan-out counts raw references, including repeats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpansionLimits {
    pub max_depth: usize,
    pub max_fan_out: usize,
    pub max_nodes: usize,
    pub max_members: usize,
}

/// Keep the target tenant even when two directories reuse the same local ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberRef {
    pub tenant_id: i64,
    pub id: i64,
}

#[derive(Clone, Copy)]
pub struct DirectoryObject<'a> {
    pub scope: Scope<'a>,
    pub id: i64,
    pub hidden: bool,
    pub dn: &'a str,
    /// None for an individual, Some for a group, including an empty group.
    pub members: Option<&'a [MemberRef]>,
}

/// No directory identifiers, DNs or paths in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpansionError {
    InvalidScope,
    InvalidLimits,
    CrossTenant,
    InvalidId,
    InvalidDn,
    DuplicateId,
    DuplicateDn,
    MissingObject,
    NotGroup,
    Cycle,
    TooManyObjects,
    TooManyEdges,
    FanOutExceeded,
    TooDeep,
    TooManyNodes,
    TooManyMembers,
    AllocationFailed,
}

impl MemberRef {
    fn validate(self, viewer: Scope<'_>) -> Result<(), ExpansionError> {
        if self.tenant_id != viewer.tenant_id {
            return Err(ExpansionError::CrossTenant);
        }
        if self.id <= 0 {
            return Err(ExpansionError::InvalidId);
        }
        Ok(())
    }
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_SEGMENT_BYTES
        && segment.trim() == segment
        && !segment.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '*' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{206f}' | '\u{feff}'
                )
        })
}

enum Visit {
    Unseen,
    Active,
    Complete(usize),
}

struct Node<'a> {
    object: DirectoryObject<'a>,
    visit: Visit,
}

fn index_snapshot<'a>(
    viewer: Scope<'_>,
    objects: &[DirectoryObject<'a>],
    limits: ExpansionLimits,
) -> Result<HashMap<i64, Node<'a>>, ExpansionError> {
    use ExpansionError::*;
    if objects.len() > MAX_OBJECTS {
        return Err(TooManyObjects);
    }
    let mut nodes = HashMap::new();
    let mut dns = HashSet::new();
    nodes
        .try_reserve(objects.len())
        .map_err(|_| AllocationFailed)?;
    dns.try_reserve(objects.len())
        .map_err(|_| AllocationFailed)?;
    let mut edges_left = MAX_EDGES;
    for &object in objects {
        if object.scope.tenant_id != viewer.tenant_id {
            return Err(CrossTenant);
        }
        if object.hidden || object.scope != viewer {
            return Err(InvalidScope);
        }
        if object.id <= 0 {
            return Err(InvalidId);
        }
        if object.dn.len() > MAX_DN_BYTES || validate_dn(object.dn).is_err() {
            return Err(InvalidDn);
        }
        if !dns.insert(object.dn) {
            return Err(DuplicateDn);
        }
        let members = object.members.unwrap_or_default();
        if members.len() > limits.max_fan_out {
            return Err(FanOutExceeded);
        }
        edges_left = edges_left.checked_sub(members.len()).ok_or(TooManyEdges)?;
        let node = Node {
            object,
            visit: Visit::Unseen,
        };
        if nodes.insert(object.id, node).is_some() {
            return Err(DuplicateId);
        }
    }
    // Validate every target before looking up its tenant-local ID, even on
    // edges outside this root's traversal or pointing to a completed node.
    for object in objects {
        for edge in object.members.unwrap_or_default() {
            edge.validate(viewer)?;
            if !nodes.contains_key(&edge.id) {
                return Err(MissingObject);
            }
        }
    }
    Ok(nodes)
}

struct Frame<'a> {
    id: i64,
    remaining: std::slice::Iter<'a, MemberRef>,
    height: usize,
}

/// Return distinct individual DNs in byte order, or fail the entire expansion.
/// Supply one visible row per object in a single tenant and address book
/// segment. Validate the whole snapshot, then traverse only the requested group.
pub fn expand_group<'a>(
    viewer: Scope<'_>,
    root: MemberRef,
    objects: &[DirectoryObject<'a>],
    limits: ExpansionLimits,
) -> Result<Vec<&'a str>, ExpansionError> {
    use ExpansionError::*;
    if viewer.tenant_id <= 0 || !viewer.abp_segment.is_some_and(valid_segment) {
        return Err(InvalidScope);
    }
    if !(1..=MAX_DEPTH).contains(&limits.max_depth)
        || !(1..=MAX_FAN_OUT).contains(&limits.max_fan_out)
        || !(1..=MAX_NODES).contains(&limits.max_nodes)
        || !(1..=MAX_MEMBERS).contains(&limits.max_members)
    {
        return Err(InvalidLimits);
    }
    root.validate(viewer)?;
    let mut nodes = index_snapshot(viewer, objects, limits)?;
    let start = nodes.get_mut(&root.id).ok_or(MissingObject)?;
    let members = start.object.members.ok_or(NotGroup)?;
    start.visit = Visit::Active;
    let mut nodes_left = limits.max_nodes.checked_sub(1).ok_or(TooManyNodes)?;
    let mut output = Vec::new();
    output
        .try_reserve(limits.max_members.min(objects.len()))
        .map_err(|_| AllocationFailed)?;
    let mut stack = Vec::new();
    stack
        .try_reserve(limits.max_depth)
        .map_err(|_| AllocationFailed)?;
    stack.push(Frame {
        id: root.id,
        remaining: members.iter(),
        height: 1,
    });

    // Only active ancestors form cycles. Cache each completed subtree's height
    // so a later, longer route to it cannot bypass the depth limit.
    while let Some(frame) = stack.last_mut() {
        let Some(edge) = frame.remaining.next() else {
            let height = frame.height;
            nodes.get_mut(&frame.id).ok_or(MissingObject)?.visit = Visit::Complete(height);
            stack.pop();
            if let Some(parent) = stack.last_mut() {
                parent.height = parent.height.max(height.checked_add(1).ok_or(TooDeep)?);
            }
            continue;
        };
        let node = nodes.get_mut(&edge.id).ok_or(MissingObject)?;
        match node.visit {
            Visit::Active => return Err(Cycle),
            Visit::Complete(height) => {
                frame.height = frame.height.max(height.checked_add(1).ok_or(TooDeep)?);
                if stack.len().checked_add(height).ok_or(TooDeep)? > limits.max_depth {
                    return Err(TooDeep);
                }
            }
            Visit::Unseen => {
                nodes_left = nodes_left.checked_sub(1).ok_or(TooManyNodes)?;
                if let Some(children) = node.object.members {
                    if stack.len() >= limits.max_depth {
                        return Err(TooDeep);
                    }
                    node.visit = Visit::Active;
                    stack.push(Frame {
                        id: edge.id,
                        remaining: children.iter(),
                        height: 1,
                    });
                } else {
                    if output.len() >= limits.max_members {
                        return Err(TooManyMembers);
                    }
                    output.push(node.object.dn);
                    node.visit = Visit::Complete(0);
                }
            }
        }
    }
    output.sort_unstable();
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{ExpansionError::*, *};

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("east"),
    };
    const LIMITS: ExpansionLimits = ExpansionLimits {
        max_depth: MAX_DEPTH,
        max_fan_out: MAX_FAN_OUT,
        max_nodes: MAX_NODES,
        max_members: MAX_MEMBERS,
    };

    const fn local(id: i64) -> MemberRef {
        MemberRef {
            tenant_id: VIEWER.tenant_id,
            id,
        }
    }

    fn person(id: i64, dn: &str) -> DirectoryObject<'_> {
        DirectoryObject {
            scope: VIEWER,
            id,
            hidden: false,
            dn,
            members: None,
        }
    }

    fn group<'a>(id: i64, dn: &'a str, members: &'a [MemberRef]) -> DirectoryObject<'a> {
        DirectoryObject {
            members: Some(members),
            ..person(id, dn)
        }
    }

    fn expand<'a>(
        rows: &[DirectoryObject<'a>],
        limits: ExpansionLimits,
    ) -> Result<Vec<&'a str>, ExpansionError> {
        expand_group(VIEWER, local(1), rows, limits)
    }

    #[test]
    fn diamond_and_repeats_count_each_object_once_and_return_only_sorted_leaves() {
        let root = [local(2), local(3), local(2), local(5)];
        let branch = [local(4)];
        let leaves = [local(5), local(6), local(5)];
        let mut rows = [
            group(1, "CN=Root", &root),
            group(2, "CN=Left", &branch),
            group(3, "CN=Right", &branch),
            group(4, "CN=Shared", &leaves),
            person(5, "CN=Z"),
            person(6, "CN=A"),
            person(7, "CN=Unrelated"),
        ];
        let limits = ExpansionLimits {
            max_depth: 3,
            max_fan_out: 4,
            max_nodes: 6,
            max_members: 2,
        };
        assert_eq!(expand(&rows, limits), Ok(vec!["CN=A", "CN=Z"]));
        rows.reverse();
        assert_eq!(expand(&rows, limits), Ok(vec!["CN=A", "CN=Z"]));
        let fewer_nodes = ExpansionLimits {
            max_nodes: 5,
            ..limits
        };
        let fewer_members = ExpansionLimits {
            max_members: 1,
            ..limits
        };
        let fewer_edges = ExpansionLimits {
            max_fan_out: 3,
            ..limits
        };
        assert_eq!(expand(&rows, fewer_nodes), Err(TooManyNodes));
        assert_eq!(expand(&rows, fewer_members), Err(TooManyMembers));
        assert_eq!(expand(&rows, fewer_edges), Err(FanOutExceeded));
    }

    #[test]
    fn self_loop_and_non_root_cycle_refuse_all_results() {
        assert_eq!(
            expand(&[group(1, "CN=Root", &[local(1)])], LIMITS),
            Err(Cycle)
        );
        let error = expand(
            &[
                group(1, "CN=Root", &[local(5), local(2)]),
                group(2, "CN=First", &[local(3)]),
                group(3, "CN=Next", &[local(4)]),
                group(4, "CN=Last", &[local(2)]),
                person(5, "CN=Private"),
            ],
            LIMITS,
        )
        .unwrap_err();
        assert_eq!(format!("{error:?}"), "Cycle");
    }

    #[test]
    fn longest_path_includes_the_entire_shared_subtree_in_either_order() {
        let tail = [local(4)];
        let shared = [local(3)];
        for edges in [[local(3), local(2)], [local(2), local(3)]] {
            let rows = [
                group(1, "CN=Root", &edges),
                group(2, "CN=Detour", &shared),
                group(3, "CN=Shared", &tail),
                group(4, "CN=Empty", &[]),
            ];
            let four = ExpansionLimits {
                max_depth: 4,
                ..LIMITS
            };
            let three = ExpansionLimits {
                max_depth: 3,
                ..LIMITS
            };
            assert_eq!(expand(&rows, four), Ok(vec![]));
            assert_eq!(expand(&rows, three), Err(TooDeep));
        }
    }

    #[test]
    fn full_snapshot_chain_stops_at_the_hard_depth_cap() {
        let next: Vec<_> = (2..).take(MAX_OBJECTS).map(local).collect();
        let names: Vec<_> = (1..=MAX_OBJECTS).map(|i| format!("CN=G{i}")).collect();
        let mut rows: Vec<_> = (1..)
            .zip(&names)
            .zip(&next)
            .map(|((id, name), edge)| group(id, name, std::slice::from_ref(edge)))
            .collect();
        rows[MAX_OBJECTS - 1].members = Some(&[]);
        assert_eq!(expand(&rows, LIMITS), Err(TooDeep));
        rows[MAX_DEPTH - 1].members = Some(&[]);
        assert_eq!(expand(&rows, LIMITS), Ok(vec![]));
    }

    #[test]
    fn member_ceiling_is_global_across_groups() {
        let edges: Vec<_> = (4..).take(MAX_MEMBERS).map(local).collect();
        let names: Vec<_> = edges
            .iter()
            .map(|edge| format!("CN=U{}", edge.id))
            .collect();
        let root = [local(2), local(3)];
        let mut rows = vec![group(1, "CN=Root", &root), group(2, "CN=Nested", &edges)];
        for (edge, name) in edges.iter().zip(&names) {
            rows.push(person(edge.id, name));
        }
        rows.push(person(3, "CN=Extra"));
        assert_eq!(expand(&rows, LIMITS), Err(TooManyMembers));
        assert_eq!(
            expand_group(VIEWER, local(2), &rows, LIMITS).map(|dns| dns.len()),
            Ok(MAX_MEMBERS)
        );
    }

    #[test]
    fn foreign_references_cannot_alias_local_ids_even_after_a_valid_edge() {
        let foreign = MemberRef {
            tenant_id: 8,
            id: 2,
        };
        let first = [local(2), local(3)];
        let nested = [foreign];
        let mut rows = [
            group(1, "CN=Root", &first),
            person(2, "CN=Private"),
            group(3, "CN=Nested", &nested),
        ];
        assert_eq!(expand(&rows, LIMITS), Err(CrossTenant));
        rows[2].members = Some(&[]);
        assert_eq!(
            expand_group(VIEWER, foreign, &rows, LIMITS),
            Err(CrossTenant)
        );
        rows[1].scope.tenant_id = 8;
        assert_eq!(expand(&rows, LIMITS), Err(CrossTenant));
        rows[1].scope = Scope {
            abp_segment: Some("East"),
            ..VIEWER
        };
        assert_eq!(expand(&rows, LIMITS), Err(InvalidScope));
        rows[1].scope = VIEWER;
        rows[1].hidden = true;
        assert_eq!(expand(&rows, LIMITS), Err(InvalidScope));
    }

    #[test]
    fn malformed_policy_or_viewer_is_rejected_before_lookup() {
        for invalid in [0, usize::MAX] {
            for limits in [
                ExpansionLimits {
                    max_depth: invalid,
                    ..LIMITS
                },
                ExpansionLimits {
                    max_fan_out: invalid,
                    ..LIMITS
                },
                ExpansionLimits {
                    max_nodes: invalid,
                    ..LIMITS
                },
                ExpansionLimits {
                    max_members: invalid,
                    ..LIMITS
                },
            ] {
                assert_eq!(expand(&[], limits), Err(InvalidLimits));
            }
        }
        let long = "a".repeat(MAX_SEGMENT_BYTES + 1);
        for segment in [None, Some(""), Some(" east"), Some("*"), Some(&long)] {
            let viewer = Scope {
                abp_segment: segment,
                ..VIEWER
            };
            assert_eq!(
                expand_group(viewer, local(1), &[], LIMITS),
                Err(InvalidScope)
            );
        }
        let invalid = Scope {
            tenant_id: 0,
            ..VIEWER
        };
        assert_eq!(
            expand_group(invalid, local(1), &[], LIMITS),
            Err(InvalidScope)
        );
    }

    #[test]
    fn invalid_text_in_scope_or_dn_fails_closed_including_escaped_octets() {
        for c in [
            '\0', '\n', '\u{85}', '\u{061c}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}',
            '\u{2069}',
        ] {
            let segment = format!("e{c}ast");
            let viewer = Scope {
                abp_segment: Some(&segment),
                ..VIEWER
            };
            assert_eq!(
                expand_group(viewer, local(1), &[], LIMITS),
                Err(InvalidScope)
            );
            let dn = format!("CN=A{c}B");
            assert_eq!(expand(&[group(1, &dn, &[])], LIMITS), Err(InvalidDn));
        }
        let long = format!("CN={}", "x".repeat(MAX_DN_BYTES));
        for dn in [
            "",
            "no-assertion",
            r"CN=A\00B",
            r"CN=A\E2\80\A8B",
            r"CN=A\E2\80\AEB",
            &long,
        ] {
            let error =
                expand(&[group(1, "CN=Root", &[local(2)]), person(2, dn)], LIMITS).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidDn");
        }
    }

    #[test]
    fn missing_ambiguous_and_invalid_identities_fail_closed() {
        let edges = [local(2)];
        let root = group(1, "CN=Root", &edges);
        assert_eq!(expand(&[], LIMITS), Err(MissingObject));
        assert_eq!(expand(&[root], LIMITS), Err(MissingObject));
        assert_eq!(expand(&[person(1, "CN=User")], LIMITS), Err(NotGroup));
        assert_eq!(
            expand(&[root, person(1, "CN=Other")], LIMITS),
            Err(DuplicateId)
        );
        assert_eq!(
            expand(&[root, person(2, "CN=Root")], LIMITS),
            Err(DuplicateDn)
        );
        assert_eq!(
            expand(&[root, person(-1, "CN=User")], LIMITS),
            Err(InvalidId)
        );
        assert_eq!(
            expand(&[group(1, "CN=Root", &[local(0)])], LIMITS),
            Err(InvalidId)
        );
        assert_eq!(expand_group(VIEWER, local(0), &[], LIMITS), Err(InvalidId));
    }

    #[test]
    fn snapshot_and_work_caps_apply_before_deduplication() {
        let empty = group(1, "CN=Root", &[]);
        assert_eq!(expand(&[empty], LIMITS), Ok(vec![]));
        assert_eq!(
            expand(&vec![empty; MAX_OBJECTS + 1], LIMITS),
            Err(TooManyObjects)
        );
        let repeats = vec![local(2); MAX_FAN_OUT + 1];
        assert_eq!(
            expand(&[group(1, "CN=Root", &repeats)], LIMITS),
            Err(FanOutExceeded)
        );

        let names: Vec<_> = (0..=MAX_EDGES / MAX_FAN_OUT)
            .map(|i| format!("CN=G{i}"))
            .collect();
        let mut rows = vec![person(2, "CN=User")];
        let mut left = MAX_EDGES;
        for (id, name) in (3..).zip(&names) {
            let count = left.min(MAX_FAN_OUT);
            rows.push(group(id, name, &repeats[..count]));
            left -= count;
        }
        rows.push(empty);
        assert_eq!(expand(&rows, LIMITS), Ok(vec![]));
        rows.pop();
        rows.push(group(1, "CN=Root", &repeats[..1]));
        assert_eq!(expand(&rows, LIMITS), Err(TooManyEdges));
    }
}
