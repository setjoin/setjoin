//! Read-only structural preflight for one verified owner's notebooks. Supply
//! complete, current trees from trusted storage, including both sides of a
//! move. The write boundary still owns live grants, sharing and version checks.
#![forbid(unsafe_code)]

use crate::canonical::{normalize_required_title, PAGE_DEPTH_MAX, SUBTREE_MAX, TITLE_MAX};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

pub type Id = [u8; 16];
/// Count notebooks as level one and include every root in the node budget.
pub const MAX_DEPTH: usize = PAGE_DEPTH_MAX;
pub const MAX_NODES: usize = SUBTREE_MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerScope {
    pub tenant: i64,
    pub owner: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    Notebook { shared: bool },
    SectionGroup,
    Section,
}

#[derive(Clone, Copy)]
pub struct Node<'a> {
    pub id: Id,
    pub scope: OwnerScope,
    pub kind: NodeKind,
    pub parent: Option<Id>,
    pub name: &'a str,
    /// Owner of any personal tags carried with this node, including its pages.
    /// Supply None only for a known absence. Never include tag text.
    pub personal_tag_owner: Option<OwnerScope>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HierarchyError {
    Unavailable,
    InvalidId,
    DuplicateId,
    InvalidParent,
    InvalidName,
    DuplicateName,
    Cycle,
    DepthLimit,
    NodeLimit,
    PersonalTagLeak,
}

/// Bind the scope to the authenticated tenant and actor, never to request data.
pub fn validate_hierarchy(scope: OwnerScope, nodes: &[Node<'_>]) -> Result<(), HierarchyError> {
    checked_tree(scope, nodes).map(|_| ())
}

/// Check the original snapshot before replacing a single edge in memory.
/// Groups and sections can move between notebooks of the same owner. A
/// same-parent move is valid for reordering. Notebooks must remain roots.
pub fn validate_reparent(
    scope: OwnerScope,
    nodes: &[Node<'_>],
    source: Id,
    destination: Id,
) -> Result<(), HierarchyError> {
    let mut tree = checked_tree(scope, nodes)?;
    let node = tree.get_mut(&source).ok_or(HierarchyError::Unavailable)?;
    if source == destination {
        return Err(HierarchyError::Cycle);
    }
    node.parent = Some(destination);
    check_layout(&tree)
}

struct Entry {
    parent: Option<Id>,
    kind: NodeKind,
    name_key: String,
    has_personal_tags: bool,
}

fn checked_tree(
    scope: OwnerScope,
    nodes: &[Node<'_>],
) -> Result<BTreeMap<Id, Entry>, HierarchyError> {
    if nodes.len() > MAX_NODES {
        return Err(HierarchyError::NodeLimit);
    }
    if scope.tenant <= 0 || scope.owner <= 0 || nodes.iter().any(|node| node.scope != scope) {
        return Err(HierarchyError::Unavailable);
    }
    if nodes.is_empty() {
        return Err(HierarchyError::InvalidParent);
    }
    let mut tree = BTreeMap::new();
    for node in nodes {
        if node.id == [0; 16] || node.parent == Some([0; 16]) {
            return Err(HierarchyError::InvalidId);
        }
        if node.personal_tag_owner.is_some_and(|owner| owner != scope) {
            return Err(HierarchyError::PersonalTagLeak);
        }
        let entry = Entry {
            parent: node.parent,
            kind: node.kind,
            name_key: name_key(node.name)?,
            has_personal_tags: node.personal_tag_owner.is_some(),
        };
        if tree.insert(node.id, entry).is_some() {
            return Err(HierarchyError::DuplicateId);
        }
    }
    check_layout(&tree)?;
    Ok(tree)
}

fn name_key(raw: &str) -> Result<String, HierarchyError> {
    if raw.len() > TITLE_MAX * 4 || raw.chars().any(char::is_control) {
        return Err(HierarchyError::InvalidName);
    }
    let title = normalize_required_title(raw).map_err(|_| HierarchyError::InvalidName)?;
    if title.trim().is_empty() {
        return Err(HierarchyError::InvalidName);
    }
    // Decompose before folding combining iota. Uppercase expansion followed
    // by scalar lowercase unifies ligatures and final sigma. Default Unicode
    // folding preserves dotless i and uses uppercase for Cherokee.
    let mut folded = String::new();
    for c in title.nfd() {
        match c {
            '\u{0131}' => folded.push(c),
            'ẞ' => folded.push_str("ss"),
            '\u{13a0}'..='\u{13fd}' | '\u{ab70}'..='\u{abbf}' => folded.extend(c.to_uppercase()),
            _ => folded.extend(c.to_uppercase().flat_map(char::to_lowercase)),
        }
    }
    Ok(folded.nfc().collect())
}

fn check_layout(tree: &BTreeMap<Id, Entry>) -> Result<(), HierarchyError> {
    let mut names = BTreeSet::new();
    let mut children: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    let mut pending = Vec::new();
    for (&id, node) in tree {
        match (node.kind, node.parent) {
            (NodeKind::Notebook { shared }, None) => pending.push((id, 1usize, shared)),
            (NodeKind::SectionGroup | NodeKind::Section, Some(parent)) => {
                let container = tree.get(&parent).ok_or(HierarchyError::Unavailable)?;
                if container.kind == NodeKind::Section {
                    return Err(HierarchyError::InvalidParent);
                }
                children.entry(parent).or_default().push(id);
            }
            _ => return Err(HierarchyError::InvalidParent),
        }
        if !names.insert((node.parent, &node.name_key)) {
            return Err(HierarchyError::DuplicateName);
        }
    }

    // Every non-root has exactly one existing parent. Each reachable edge
    // is consumed once. Any edges left over belong to a cyclic component.
    while let Some((id, depth, shared)) = pending.pop() {
        let node = tree.get(&id).ok_or(HierarchyError::Unavailable)?;
        if shared && node.has_personal_tags {
            return Err(HierarchyError::PersonalTagLeak);
        }
        if let Some(branch) = children.remove(&id) {
            let next = depth
                .checked_add(1)
                .filter(|&d| d <= MAX_DEPTH)
                .ok_or(HierarchyError::DepthLimit)?;
            pending.extend(branch.into_iter().map(|child| (child, next, shared)));
        }
    }
    if !children.is_empty() {
        return Err(HierarchyError::Cycle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use HierarchyError::*;
    use NodeKind::*;

    const OWNER: OwnerScope = OwnerScope {
        tenant: 1,
        owner: 7,
    };

    fn id(n: u8) -> Id {
        [n; 16]
    }

    fn node(n: u8, parent: Option<u8>, kind: NodeKind, name: &str) -> Node<'_> {
        Node {
            id: id(n),
            scope: OWNER,
            kind,
            parent: parent.map(id),
            name,
            personal_tag_owner: None,
        }
    }

    fn tree() -> [Node<'static>; 5] {
        [
            node(1, None, Notebook { shared: false }, "Home"),
            node(2, Some(1), SectionGroup, "Projects"),
            node(3, Some(2), SectionGroup, "Current"),
            node(4, Some(3), Section, "Design"),
            node(5, None, Notebook { shared: false }, "Archive"),
        ]
    }

    #[test]
    fn accepts_unordered_trees_reordering_and_same_owner_moves() {
        let mut nodes = tree();
        nodes.reverse();
        assert_eq!(validate_hierarchy(OWNER, &nodes), Ok(()));
        for (source, target) in [(4, 3), (4, 1), (4, 2), (2, 5)] {
            assert_eq!(
                validate_reparent(OWNER, &nodes, id(source), id(target)),
                Ok(())
            );
        }
    }

    #[test]
    fn rejects_self_descendant_and_disconnected_cycles_even_if_move_would_repair_them() {
        let mut nodes = tree();
        for target in [2, 3] {
            assert_eq!(
                validate_reparent(OWNER, &nodes, id(2), id(target)),
                Err(Cycle)
            );
            nodes[1].parent = Some(id(target));
            assert_eq!(validate_hierarchy(OWNER, &nodes), Err(Cycle));
            assert_eq!(validate_reparent(OWNER, &nodes, id(2), id(1)), Err(Cycle));
            nodes[1].parent = Some(id(1));
        }
    }

    #[test]
    fn rejects_missing_ambiguous_and_misplaced_nodes() {
        assert!(validate_hierarchy(OWNER, &[]).is_err());
        let mut nodes = tree();
        for (source, target, error) in [
            (1, 5, InvalidParent),
            (2, 4, InvalidParent),
            (9, 2, Unavailable),
            (2, 9, Unavailable),
        ] {
            assert_eq!(
                validate_reparent(OWNER, &nodes, id(source), id(target)),
                Err(error)
            );
        }
        nodes[3].parent = None;
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(InvalidParent));
        nodes[3].parent = Some(id(9));
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(Unavailable));
        nodes[3].parent = Some(id(0));
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(InvalidId));
        nodes[3].parent = Some(id(3));
        nodes[3].id = id(0);
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(InvalidId));
        nodes[3].id = id(5);
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(DuplicateId));
    }

    #[test]
    fn depth_includes_the_deepest_moved_descendant() {
        let mut nodes = tree().to_vec();
        let mut parent = 5;
        for n in 6..=10 {
            nodes.push(node(n, Some(parent), SectionGroup, "Subgroup"));
            parent = n;
        }
        // Archive through group 9 occupies five levels. The subtree adds three.
        assert_eq!(validate_reparent(OWNER, &nodes, id(2), id(9)), Ok(()));
        assert_eq!(
            validate_reparent(OWNER, &nodes, id(2), id(10)),
            Err(DepthLimit)
        );
        nodes[1].parent = Some(id(10));
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(DepthLimit));
    }

    #[test]
    fn bounds_the_whole_snapshot_before_indexing() {
        let names: Vec<_> = (1..MAX_NODES).map(|n| n.to_string()).collect();
        let mut nodes = vec![tree()[0]];
        for (n, name) in names.iter().enumerate() {
            let mut section = node(2, Some(1), Section, name);
            section.id = (n as u128 + 1).to_be_bytes();
            nodes.push(section);
        }
        assert_eq!(validate_hierarchy(OWNER, &nodes), Ok(()));
        nodes.push(tree()[0]);
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(NodeLimit));
    }

    #[test]
    fn names_are_unique_across_sibling_kinds_and_at_the_root() {
        let mut nodes = tree();
        for (a, b) in [
            (" Café ", "CAFE\u{301}"),
            ("Straße", "STRASSE"),
            ("STRAẞE", "strasse"),
            ("ΟΣ", "ος"),
            ("ﬃ", "FFI"),
            ("İ", "i\u{307}"),
        ] {
            nodes[1].name = a;
            nodes[3].name = b;
            assert_eq!(validate_hierarchy(OWNER, &nodes), Ok(()));
            assert_eq!(
                validate_reparent(OWNER, &nodes, id(4), id(1)),
                Err(DuplicateName)
            );
        }
        nodes[1].name = "I";
        nodes[3].name = "ı";
        assert_eq!(validate_reparent(OWNER, &nodes, id(4), id(1)), Ok(()));
        nodes[4].name = "HOME";
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(DuplicateName));
    }

    #[test]
    fn bounds_titles_before_and_after_normalization() {
        for bad in [
            "",
            "  ",
            "\u{a0}",
            "a\0b",
            "a\nb",
            &"a".repeat(TITLE_MAX + 1),
            &format!("x{}", " ".repeat(TITLE_MAX * 4)),
        ] {
            let mut nodes = tree();
            nodes[1].name = bad;
            assert_eq!(validate_hierarchy(OWNER, &nodes), Err(InvalidName));
        }
        let mut nodes = tree();
        let exact = "📝".repeat(TITLE_MAX);
        nodes[1].name = &exact;
        assert_eq!(validate_hierarchy(OWNER, &nodes), Ok(()));
    }

    #[test]
    fn requires_verified_scope_on_every_node_and_personal_tag() {
        for foreign in [
            OwnerScope { owner: 8, ..OWNER },
            OwnerScope { tenant: 2, ..OWNER },
        ] {
            let mut nodes = tree();
            assert_eq!(validate_hierarchy(foreign, &nodes), Err(Unavailable));
            for index in [1, 3, 4] {
                nodes[index].scope = foreign;
                assert_eq!(
                    validate_reparent(OWNER, &nodes, id(2), id(5)),
                    Err(Unavailable)
                );
                nodes[index].scope = OWNER;
            }
            nodes[3].personal_tag_owner = Some(foreign);
            assert_eq!(validate_hierarchy(OWNER, &nodes), Err(PersonalTagLeak));
        }
    }

    #[test]
    fn shared_destination_cannot_receive_personal_tags_from_a_nested_section() {
        let mut nodes = tree();
        nodes[4].kind = Notebook { shared: true };
        assert_eq!(validate_reparent(OWNER, &nodes, id(2), id(5)), Ok(()));
        nodes[3].personal_tag_owner = Some(OWNER);
        assert_eq!(validate_reparent(OWNER, &nodes, id(4), id(1)), Ok(()));
        assert_eq!(
            validate_reparent(OWNER, &nodes, id(2), id(5)),
            Err(PersonalTagLeak)
        );
        nodes[1].parent = Some(id(5));
        assert_eq!(validate_hierarchy(OWNER, &nodes), Err(PersonalTagLeak));
    }
}
