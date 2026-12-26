//! Transitive LDAP `memberOf` over an authorized directory snapshot. Derive the
//! viewer's tenant and address book policy from the bound identity. Never use
//! request attributes as membership edges or visibility metadata.
#![forbid(unsafe_code)]

pub use super::address_list_eval::Scope;
use std::collections::{BTreeMap, VecDeque};

pub const MAX_DEPTH: usize = 8;
pub const MAX_NODES: usize = 1_000;
pub const MAX_OBJECTS: usize = 4_096;
pub const MAX_EDGES: usize = 16_384;
pub const MAX_SEGMENT_BYTES: usize = 256;
pub const MAX_DN_BYTES: usize = 1_024;

/// One row per object, including the subject. Positive IDs and direct parent
/// references use the same tenant-local namespace across people and groups.
#[derive(Clone, Copy)]
pub struct DirectoryObject<'a> {
    pub id: i64,
    pub scope: Scope<'a>,
    pub hidden: bool,
    /// Canonical directory DN for a group. Other objects have no group DN
    /// and can only participate as the starting subject.
    pub group_dn: Option<&'a str>,
    pub parent_ids: &'a [i64],
}

impl DirectoryObject<'_> {
    fn visible(&self, viewer: Scope<'_>) -> bool {
        !self.hidden && self.scope == viewer
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    InvalidScope,
    InvalidId,
    DuplicateId,
    InvalidGroupDn,
    TooManyObjects,
    TooManyEdges,
    TooDeep,
    TooManyNodes,
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && !value.contains('*')
        && !value.contains(char::is_control)
}

/// Return distinct visible group DNs in byte order. A missing or invisible
/// subject has no visible memberships. Missing and invisible parents end a path.
///
/// Direct parents have depth one. Count each reachable group ID once, at its
/// shortest visible distance, excluding the subject. Callers can lower either
/// hard limit. Exceeding a limit fails the entire lookup without a partial list.
pub fn resolve_member_of<'a>(
    viewer: Scope<'_>,
    subject_id: i64,
    objects: &[DirectoryObject<'a>],
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<&'a str>, ResolveError> {
    use ResolveError::*;
    let segment = viewer.abp_segment.ok_or(InvalidScope)?;
    if viewer.tenant_id <= 0 || !valid_text(segment, MAX_SEGMENT_BYTES) {
        return Err(InvalidScope);
    }
    if subject_id <= 0 {
        return Err(InvalidId);
    }
    if objects.len() > MAX_OBJECTS {
        return Err(TooManyObjects);
    }

    // Reject ambiguous identities even when the rows disagree on visibility.
    let mut unvisited = BTreeMap::new();
    for object in objects {
        if object.scope.tenant_id != viewer.tenant_id {
            continue;
        }
        if object.id <= 0 {
            return Err(InvalidId);
        }
        if unvisited.insert(object.id, object).is_some() {
            return Err(DuplicateId);
        }
    }
    let Some(subject) = unvisited.remove(&subject_id).filter(|o| o.visible(viewer)) else {
        return Ok(Vec::new());
    };

    let mut pending = VecDeque::from([(subject, max_depth.min(MAX_DEPTH))]);
    let mut edges_left = MAX_EDGES;
    let node_limit = max_nodes.min(MAX_NODES);
    let mut dns = Vec::new();
    while let Some((object, depth_left)) = pending.pop_front() {
        // Duplicate and dangling edges still cost work.
        edges_left = edges_left
            .checked_sub(object.parent_ids.len())
            .ok_or(TooManyEdges)?;
        for &id in object.parent_ids {
            if id <= 0 {
                return Err(InvalidId);
            }
            // Removing on discovery breaks cycles and coalesces shared paths.
            // Check visibility before reading a DN or enqueuing any ancestors.
            let Some(parent) = unvisited.remove(&id).filter(|o| o.visible(viewer)) else {
                continue;
            };
            let Some(dn) = parent.group_dn else {
                continue;
            };
            let next_depth = depth_left.checked_sub(1).ok_or(TooDeep)?;
            if dns.len() >= node_limit {
                return Err(TooManyNodes);
            }
            if !valid_text(dn, MAX_DN_BYTES) {
                return Err(InvalidGroupDn);
            }
            dns.push(dn);
            pending.push_back((parent, next_depth));
        }
    }
    dns.sort_unstable();
    dns.dedup();
    Ok(dns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ResolveError::*;

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("east"),
    };

    fn subject(parent_ids: &[i64]) -> DirectoryObject<'_> {
        DirectoryObject {
            id: 1,
            scope: VIEWER,
            hidden: false,
            group_dn: None,
            parent_ids,
        }
    }

    fn group<'a>(id: i64, dn: &'a str, parents: &'a [i64]) -> DirectoryObject<'a> {
        DirectoryObject {
            id,
            group_dn: Some(dn),
            ..subject(parents)
        }
    }

    #[test]
    fn invalid_viewer_never_matches_even_identical_rows() {
        let long = "e".repeat(MAX_SEGMENT_BYTES + 1);
        for (tenant_id, abp_segment) in [
            (0, Some("east")),
            (-1, Some("east")),
            (7, None),
            (7, Some("")),
            (7, Some(" east")),
            (7, Some("e*")),
            (7, Some("e\tast")),
            (7, Some(long.as_str())),
        ] {
            let scope = Scope {
                tenant_id,
                abp_segment,
            };
            let mut rows = [subject(&[2]), group(2, "cn=team", &[])];
            for row in &mut rows {
                row.scope = scope;
            }
            assert_eq!(resolve_member_of(scope, 1, &rows, 1, 1), Err(InvalidScope));
        }
    }

    #[test]
    fn invisible_subjects_and_intermediates_are_dead_ends() {
        for (tenant_id, abp_segment, hidden) in [
            (7, Some("east"), true),
            (8, Some("east"), false),
            (7, Some("East"), false),
            (7, None, false),
        ] {
            let blocked = DirectoryObject {
                scope: Scope {
                    tenant_id,
                    abp_segment,
                },
                hidden,
                ..group(3, "cn=private", &[4])
            };
            let rows = [
                subject(&[2]),
                group(2, "cn=team", &[3]),
                blocked,
                group(4, "cn=ancestor", &[]),
            ];
            assert_eq!(resolve_member_of(VIEWER, 3, &rows, 0, 0), Ok(vec![]));
            assert_eq!(resolve_member_of(VIEWER, 2, &rows, 2, 2), Ok(vec![]));
            assert_eq!(
                resolve_member_of(VIEWER, 1, &rows, 1, 1),
                Ok(vec!["cn=team"])
            );
        }
    }

    #[test]
    fn a_hidden_shortcut_cannot_shorten_or_suppress_a_visible_path() {
        let rows = [
            subject(&[2, 3]),
            DirectoryObject {
                hidden: true,
                ..group(2, "cn=private", &[5])
            },
            group(3, "cn=team", &[4]),
            group(4, "cn=division", &[5]),
            group(5, "cn=all", &[]),
        ];
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 2, 3), Err(TooDeep));
        assert_eq!(
            resolve_member_of(VIEWER, 1, &rows, 3, 3),
            Ok(vec!["cn=all", "cn=division", "cn=team"])
        );
    }

    #[test]
    fn only_visible_groups_can_supply_edges() {
        let rows = [
            subject(&[2, 3, 99]),
            DirectoryObject {
                hidden: true,
                ..group(2, "", &[4])
            },
            DirectoryObject {
                id: 3,
                ..subject(&[4])
            },
            group(4, "cn=ancestor", &[]),
        ];
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 0, 0), Ok(vec![]));
        assert_eq!(resolve_member_of(VIEWER, 99, &rows, 0, 0), Ok(vec![]));
    }

    #[test]
    fn cycles_self_links_and_shared_parents_count_once_at_shortest_depth() {
        let mut rows = [
            group(1, "cn=start", &[1, 2, 3, 2]),
            group(2, "cn=z", &[4, 3]),
            group(3, "cn=a", &[4, 1]),
            group(4, "cn=m", &[2, 4, 1]),
        ];
        for parents in [&[1, 2, 3, 2][..], &[3, 2, 1][..]] {
            rows[0].parent_ids = parents;
            let mut reversed = rows;
            reversed.reverse();
            for snapshot in [rows, reversed] {
                assert_eq!(
                    resolve_member_of(VIEWER, 1, &snapshot, 2, 3),
                    Ok(vec!["cn=a", "cn=m", "cn=z"])
                );
                assert_eq!(resolve_member_of(VIEWER, 1, &snapshot, 1, 3), Err(TooDeep));
                assert_eq!(
                    resolve_member_of(VIEWER, 1, &snapshot, 2, 2),
                    Err(TooManyNodes)
                );
            }
        }
    }

    #[test]
    fn duplicate_dns_do_not_bypass_distinct_node_budget() {
        let rows = [
            subject(&[2, 3]),
            group(2, "cn=x", &[]),
            group(3, "cn=x", &[]),
        ];
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 2), Ok(vec!["cn=x"]));
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 0, 2), Err(TooDeep));
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 1), Err(TooManyNodes));
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 0), Err(TooManyNodes));
    }

    #[test]
    fn identities_are_tenant_local_and_ambiguous_metadata_fails_closed() {
        let mut rows = [
            subject(&[2]),
            group(2, "cn=team", &[]),
            DirectoryObject {
                hidden: true,
                ..group(2, "cn=other", &[3])
            },
        ];
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 1), Err(DuplicateId));
        rows[2].scope.tenant_id = 8;
        assert_eq!(
            resolve_member_of(VIEWER, 1, &rows, 1, 1),
            Ok(vec!["cn=team"])
        );
        assert_eq!(resolve_member_of(VIEWER, 0, &rows, 1, 1), Err(InvalidId));
        rows[1].parent_ids = &[0];
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 1), Err(InvalidId));
        rows[1].id = -1;
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 1), Err(InvalidId));
    }

    #[test]
    fn invalid_visible_dn_fails_the_entire_lookup() {
        let long = "a".repeat(MAX_DN_BYTES + 1);
        for dn in ["", " ", "*", "cn=bad\0dn", "cn=bad\n", &long] {
            let rows = [subject(&[2]), group(2, "cn=team", &[3]), group(3, dn, &[])];
            assert_eq!(
                resolve_member_of(VIEWER, 1, &rows, 2, 2),
                Err(InvalidGroupDn)
            );
        }
    }

    #[test]
    fn callers_cannot_raise_depth_or_node_caps() {
        let ids: Vec<_> = (2..).take(MAX_NODES + 1).collect();
        let dns: Vec<_> = ids.iter().map(|id| format!("cn={id}")).collect();
        let mut rows = vec![subject(&ids)];
        for (&id, dn) in ids.iter().zip(&dns) {
            rows.push(group(id, dn, &[]));
        }
        let resolve = |rows: &[DirectoryObject<'_>]| {
            resolve_member_of(VIEWER, 1, rows, usize::MAX, usize::MAX).map(|dns| dns.len())
        };
        assert_eq!(resolve(&rows), Err(TooManyNodes));
        rows.pop();
        assert_eq!(resolve(&rows), Ok(MAX_NODES));

        for (row, id) in rows.iter_mut().zip(&ids) {
            row.parent_ids = std::slice::from_ref(id);
        }
        assert_eq!(resolve(&rows), Err(TooDeep));
        assert_eq!(resolve(&rows[..=MAX_DEPTH]), Ok(MAX_DEPTH));
    }

    #[test]
    fn input_and_edge_budgets_include_unproductive_work() {
        let foreign = DirectoryObject {
            scope: Scope {
                tenant_id: 8,
                ..VIEWER
            },
            ..subject(&[])
        };
        let rows = vec![foreign; MAX_OBJECTS + 1];
        assert_eq!(
            resolve_member_of(VIEWER, 1, &rows, 1, 1),
            Err(TooManyObjects)
        );
        let repeats = vec![2; MAX_EDGES];
        let mut rows = [subject(&repeats), group(2, "cn=team", &[])];
        assert_eq!(
            resolve_member_of(VIEWER, 1, &rows, 1, 1),
            Ok(vec!["cn=team"])
        );
        rows[1].parent_ids = &[99];
        assert_eq!(resolve_member_of(VIEWER, 1, &rows, 1, 1), Err(TooManyEdges));
    }
}
