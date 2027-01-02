//! Owner-only structural preflight for a section and all its pages. Supply
//! complete live trees, ACLs, effective restrictions and logical usage from
//! trusted storage after Notes admission. Recheck under the write transaction
//! before changing either notebook. A plan reserves no quota and grants no access.
#![forbid(unsafe_code)]

use crate::canonical::TITLE_MAX;
use crate::hierarchy_cycle_guard::{
    validate_reparent, HierarchyError, Id, Node, NodeKind, OwnerScope, MAX_DEPTH, MAX_NODES,
};
use crate::notes_workspace_facade::MAX_GRANTS;
use crate::recovery::{Grants, Policy, Protection};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NotebookVersion {
    pub id: Id,
    pub acl_version: i64,
}

#[derive(Clone, Copy)]
pub struct Notebook<'a> {
    pub scope: OwnerScope,
    pub version: NotebookVersion,
    /// All effective non-owner members, including readers.
    pub grants: &'a Grants,
}

/// Charge all pages and their bytes, including attachment references.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub pages: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Section<'a> {
    pub notebook: Notebook<'a>,
    pub id: Id,
    pub tree_version: i64,
    pub protection: Protection,
    pub policy: Policy,
    pub usage: Usage,
}

#[derive(Clone, Copy)]
pub struct Destination<'a> {
    pub notebook: Notebook<'a>,
    pub used: Usage,
    /// Inclusive. Zero is a hard limit.
    pub limits: Usage,
}

/// Bind owner confirmation to the exact section and both reviewed ACLs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoveRequest {
    pub operation_id: Id,
    pub section_id: Id,
    pub tree_version: i64,
    pub source: NotebookVersion,
    pub destination: NotebookVersion,
    /// The destination notebook itself or a section group beneath it.
    pub destination_parent: Id,
    pub confirm_expansion: bool,
}

/// Internal provenance only. No page content, names, grants or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoveAudit {
    pub actor: OwnerScope,
    pub request: MoveRequest,
    pub source_parent: Id,
    pub moved: Usage,
    pub source_shared: bool,
    pub destination_shared: bool,
    pub expands_access: bool,
    pub protection_before: Protection,
    pub policy: Policy,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct MovePlan {
    pub audit: MoveAudit,
    pub destination_after: Usage,
    /// Preserve the section's policy and password gate. Session unlocks expire.
    pub protection_after: Protection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoveError {
    Unavailable,
    StaleSnapshot,
    InvalidMove,
    Hierarchy(HierarchyError),
    ProtectedExpansion,
    ConfirmationRequired,
    PageQuota,
    ByteQuota,
}

impl Notebook<'_> {
    fn valid_for(self, actor: OwnerScope) -> bool {
        self.scope == actor
            && self.version.id != [0; 16]
            && self.version.acl_version >= 0
            && (self.version.acl_version > 0 || self.grants.is_empty())
            && self.grants.len() <= MAX_GRANTS
            && self.grants.keys().all(|&id| id > 0 && id != actor.owner)
    }

    // Walk only validated, unique parent edges. A group ID alone cannot
    // establish which notebook's grants or quota apply.
    fn shared_at(self, nodes: &[Node<'_>], mut id: Id) -> Result<bool, MoveError> {
        for _ in 0..MAX_DEPTH {
            let node = nodes
                .iter()
                .find(|n| n.id == id)
                .ok_or(MoveError::Unavailable)?;
            match (node.kind, node.parent) {
                (NodeKind::Notebook { shared }, None) if id == self.version.id => {
                    if !shared && !self.grants.is_empty() {
                        return Err(MoveError::Unavailable);
                    }
                    return Ok(shared);
                }
                (NodeKind::SectionGroup, Some(parent)) => id = parent,
                _ => return Err(MoveError::Unavailable),
            }
        }
        Err(MoveError::Unavailable)
    }
}

impl Destination<'_> {
    fn charge(self, moved: Usage) -> Result<Usage, MoveError> {
        let pages = self
            .used
            .pages
            .checked_add(moved.pages)
            .filter(|&total| total <= self.limits.pages)
            .ok_or(MoveError::PageQuota)?;
        let bytes = self
            .used
            .bytes
            .checked_add(moved.bytes)
            .filter(|&total| total <= self.limits.bytes)
            .ok_or(MoveError::ByteQuota)?;
        Ok(Usage { pages, bytes })
    }
}

// Validate both layouts before using the original parent for ACLs or audit.
fn checked_source_parent(
    actor: OwnerScope,
    nodes: &[Node<'_>],
    request: MoveRequest,
) -> Result<Id, MoveError> {
    if nodes.len() > MAX_NODES {
        return Err(MoveError::Hierarchy(HierarchyError::NodeLimit));
    }
    if nodes.iter().any(|node| node.scope != actor) {
        return Err(MoveError::Unavailable);
    }
    for node in nodes {
        if node.name.len() > TITLE_MAX * 4
            || node.name.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2066}'..='\u{206f}' | '\u{feff}'
                    )
            })
        {
            return Err(MoveError::Hierarchy(HierarchyError::InvalidName));
        }
    }
    validate_reparent(actor, nodes, request.section_id, request.destination_parent)
        .map_err(MoveError::Hierarchy)?;
    nodes
        .iter()
        .find(|node| node.id == request.section_id && node.kind == NodeKind::Section)
        .and_then(|node| node.parent)
        .ok_or(MoveError::InvalidMove)
}

/// Bind actor to the verified tenant and user. Only the direct owner may
/// move a section. A locked or held section may move intact within the same
/// or a narrower audience, without projecting any of its contents.
pub fn plan_section_move(
    actor: OwnerScope,
    nodes: &[Node<'_>],
    section: Section<'_>,
    destination: Destination<'_>,
    request: MoveRequest,
) -> Result<MovePlan, MoveError> {
    let source = section.notebook;
    let target = destination.notebook;
    if actor.tenant <= 0
        || actor.owner <= 0
        || !source.valid_for(actor)
        || !target.valid_for(actor)
        || section.id == [0; 16]
        || section.id != request.section_id
        || matches!(section.protection, Protection::UnlockedFor(id) if id != actor.owner)
    {
        return Err(MoveError::Unavailable);
    }
    if section.tree_version <= 0
        || section.tree_version != request.tree_version
        || source.version != request.source
        || target.version != request.destination
    {
        return Err(MoveError::StaleSnapshot);
    }
    if request.operation_id == [0; 16] || source.version.id == target.version.id {
        return Err(MoveError::InvalidMove);
    }
    let source_parent = checked_source_parent(actor, nodes, request)?;
    let source_shared = source.shared_at(nodes, source_parent)?;
    let target_shared = target.shared_at(nodes, request.destination_parent)?;
    // A shared container widens a private boundary even before its first grant.
    // Equal member counts can hide a replacement reader or a promotion.
    let expands_access = (target_shared && !source_shared)
        || target
            .grants
            .iter()
            .any(|(id, role)| source.grants.get(id) < Some(role));
    if expands_access {
        if section.protection != Protection::Open || section.policy != Policy::Clear {
            return Err(MoveError::ProtectedExpansion);
        }
        if !request.confirm_expansion {
            return Err(MoveError::ConfirmationRequired);
        }
    }
    Ok(MovePlan {
        audit: MoveAudit {
            actor,
            request,
            source_parent,
            moved: section.usage,
            source_shared,
            destination_shared: target_shared,
            expands_access,
            protection_before: section.protection,
            policy: section.policy,
        },
        destination_after: destination.charge(section.usage)?,
        protection_after: match section.protection {
            Protection::Open => Protection::Open,
            Protection::Locked | Protection::UnlockedFor(_) => Protection::Locked,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::Role::{Editor, Reader};
    use NodeKind::{Notebook as Root, SectionGroup};

    const OWNER: OwnerScope = OwnerScope {
        tenant: 7,
        owner: 9,
    };
    const SOURCE: NotebookVersion = NotebookVersion {
        id: [1; 16],
        acl_version: 4,
    };
    const TARGET: NotebookVersion = NotebookVersion {
        id: [4; 16],
        acl_version: 6,
    };
    static EMPTY: Grants = Grants::new();

    fn node(id: u8, parent: Option<u8>, kind: NodeKind, name: &'static str) -> Node<'static> {
        Node {
            id: [id; 16],
            scope: OWNER,
            kind,
            parent: parent.map(|n| [n; 16]),
            name,
            personal_tag_owner: None,
        }
    }

    struct Fixture<'a> {
        nodes: [Node<'static>; 5],
        section: Section<'a>,
        destination: Destination<'a>,
        request: MoveRequest,
    }

    fn fixture<'a>(before: &'a Grants, after: &'a Grants) -> Fixture<'a> {
        Fixture {
            nodes: [
                node(1, None, Root { shared: true }, "Projects"),
                node(2, Some(1), SectionGroup, "Current"),
                node(3, Some(2), NodeKind::Section, "Design"),
                node(4, None, Root { shared: true }, "Archive"),
                node(5, Some(4), SectionGroup, "Past"),
            ],
            section: Section {
                notebook: Notebook {
                    scope: OWNER,
                    version: SOURCE,
                    grants: before,
                },
                id: [3; 16],
                tree_version: 12,
                protection: Protection::Open,
                policy: Policy::Clear,
                usage: Usage {
                    pages: 2,
                    bytes: 100,
                },
            },
            destination: Destination {
                notebook: Notebook {
                    scope: OWNER,
                    version: TARGET,
                    grants: after,
                },
                used: Usage {
                    pages: 3,
                    bytes: 400,
                },
                limits: Usage {
                    pages: 5,
                    bytes: 500,
                },
            },
            request: MoveRequest {
                operation_id: [8; 16],
                section_id: [3; 16],
                tree_version: 12,
                source: SOURCE,
                destination: TARGET,
                destination_parent: [5; 16],
                confirm_expansion: false,
            },
        }
    }

    impl Fixture<'_> {
        fn plan(&self) -> Result<MovePlan, MoveError> {
            plan_section_move(
                OWNER,
                &self.nodes,
                self.section,
                self.destination,
                self.request,
            )
        }
    }

    #[test]
    fn narrowing_preserves_audit_and_hold_at_both_limits() {
        let before = Grants::from([(12, Editor), (13, Reader)]);
        let after = Grants::from([(12, Reader)]);
        let mut f = fixture(&before, &after);
        f.nodes.reverse();
        f.section.protection = Protection::UnlockedFor(OWNER.owner);
        f.section.policy = Policy::LegalHold;
        assert_eq!(
            f.plan(),
            Ok(MovePlan {
                audit: MoveAudit {
                    actor: OWNER,
                    request: f.request,
                    source_parent: [2; 16],
                    moved: Usage {
                        pages: 2,
                        bytes: 100
                    },
                    source_shared: true,
                    destination_shared: true,
                    expands_access: false,
                    protection_before: Protection::UnlockedFor(OWNER.owner),
                    policy: Policy::LegalHold,
                },
                destination_after: Usage {
                    pages: 5,
                    bytes: 500
                },
                protection_after: Protection::Locked,
            })
        );
        f.section.protection = Protection::Locked;
        f.request.destination_parent = TARGET.id;
        assert_eq!(f.plan().map(|p| p.protection_after), Ok(Protection::Locked));
    }

    #[test]
    fn rejects_foreign_actor_notebooks_and_nodes_even_for_empty_sections() {
        for foreign in [
            OwnerScope { tenant: 8, ..OWNER },
            OwnerScope { owner: 10, ..OWNER },
        ] {
            let mut f = fixture(&EMPTY, &EMPTY);
            f.section.usage = Usage { pages: 0, bytes: 0 };
            assert_eq!(
                plan_section_move(foreign, &f.nodes, f.section, f.destination, f.request),
                Err(MoveError::Unavailable)
            );
            f.section.notebook.scope = foreign;
            assert_eq!(f.plan(), Err(MoveError::Unavailable));
            f.section.notebook.scope = OWNER;
            f.destination.notebook.scope = foreign;
            assert_eq!(f.plan(), Err(MoveError::Unavailable));
            f.destination.notebook.scope = OWNER;
            f.nodes[4].scope = foreign;
            assert_eq!(f.plan(), Err(MoveError::Unavailable));
        }
    }

    #[test]
    fn rejects_invalid_grants_private_membership_and_foreign_unlock() {
        let oversized = (100..)
            .take(MAX_GRANTS + 1)
            .map(|id| (id, Reader))
            .collect();
        for grants in [
            Grants::from([(OWNER.owner, Editor)]),
            Grants::from([(0, Reader)]),
            oversized,
        ] {
            assert_eq!(fixture(&grants, &EMPTY).plan(), Err(MoveError::Unavailable));
            assert_eq!(fixture(&EMPTY, &grants).plan(), Err(MoveError::Unavailable));
        }
        let reader = Grants::from([(11, Reader)]);
        let mut f = fixture(&reader, &reader);
        f.nodes[3].kind = Root { shared: false };
        assert_eq!(f.plan(), Err(MoveError::Unavailable));
        f.nodes[3].kind = Root { shared: true };
        f.section.protection = Protection::UnlockedFor(11);
        assert_eq!(f.plan(), Err(MoveError::Unavailable));
    }

    #[test]
    fn initial_acl_cannot_supply_members_on_either_side_of_a_move() {
        let reader = Grants::from([(11, Reader)]);
        let mut f = fixture(&reader, &reader);
        f.section.notebook.version.acl_version = 0;
        f.request.source = f.section.notebook.version;
        assert_eq!(f.plan(), Err(MoveError::Unavailable));
        f.section.notebook.version = SOURCE;
        f.request.source = SOURCE;
        f.destination.notebook.version.acl_version = 0;
        f.request.destination = f.destination.notebook.version;
        assert_eq!(f.plan(), Err(MoveError::Unavailable));
    }

    #[test]
    fn confirmation_allows_new_readers_and_promotions_only_for_unprotected_sections() {
        let before = Grants::from([(11, Reader)]);
        for after in [Grants::from([(11, Editor)]), Grants::from([(12, Reader)])] {
            let mut f = fixture(&before, &after);
            assert_eq!(f.plan(), Err(MoveError::ConfirmationRequired));
            f.request.confirm_expansion = true;
            assert_eq!(f.plan().map(|p| p.audit.expands_access), Ok(true));
            for (protection, policy) in [
                (Protection::Locked, Policy::Clear),
                (Protection::UnlockedFor(OWNER.owner), Policy::Clear),
                (Protection::Open, Policy::Retention),
                (Protection::Open, Policy::LegalHold),
            ] {
                f.section.protection = protection;
                f.section.policy = policy;
                assert_eq!(f.plan(), Err(MoveError::ProtectedExpansion));
            }
        }
    }

    #[test]
    fn private_to_shared_expands_even_without_members_and_never_transfers_personal_tags() {
        let mut f = fixture(&EMPTY, &EMPTY);
        f.nodes[0].kind = Root { shared: false };
        f.request.confirm_expansion = true;
        f.section.protection = Protection::Locked;
        assert_eq!(f.plan(), Err(MoveError::ProtectedExpansion));
        f.section.protection = Protection::Open;
        assert_eq!(f.plan().map(|p| p.audit.expands_access), Ok(true));
        f.nodes[2].personal_tag_owner = Some(OWNER);
        assert_eq!(
            f.plan(),
            Err(MoveError::Hierarchy(HierarchyError::PersonalTagLeak))
        );
    }

    #[test]
    fn checks_versions_operation_and_actual_roots() {
        let mut f = fixture(&EMPTY, &EMPTY);
        let original = f.request;
        f.request.source.acl_version = 3;
        assert_eq!(f.plan(), Err(MoveError::StaleSnapshot));
        f.request = original;
        f.request.destination.acl_version = 5;
        assert_eq!(f.plan(), Err(MoveError::StaleSnapshot));
        f.request = original;
        f.request.tree_version = 11;
        assert_eq!(f.plan(), Err(MoveError::StaleSnapshot));
        f.request = original;
        f.request.operation_id = [0; 16];
        assert_eq!(f.plan(), Err(MoveError::InvalidMove));
        f.request = original;
        f.request.destination_parent = [2; 16];
        assert_eq!(f.plan(), Err(MoveError::Unavailable));
        f.request = original;
        f.nodes[1].parent = Some(TARGET.id);
        assert_eq!(f.plan(), Err(MoveError::Unavailable));
        f.destination.notebook.version = SOURCE;
        f.request.destination = SOURCE;
        assert_eq!(f.plan(), Err(MoveError::InvalidMove));
    }

    #[test]
    fn rejects_self_moves_corrupt_ancestry_and_group_substitution() {
        let mut f = fixture(&EMPTY, &EMPTY);
        f.request.destination_parent = f.section.id;
        assert_eq!(f.plan(), Err(MoveError::Hierarchy(HierarchyError::Cycle)));
        f.request.destination_parent = TARGET.id;
        f.nodes[1].parent = Some([5; 16]);
        f.nodes[4].parent = Some([2; 16]);
        assert_eq!(f.plan(), Err(MoveError::Hierarchy(HierarchyError::Cycle)));
        let mut f = fixture(&EMPTY, &EMPTY);
        f.nodes[2].kind = SectionGroup;
        assert_eq!(f.plan(), Err(MoveError::InvalidMove));
    }

    #[test]
    fn rejects_unsafe_names_and_oversized_snapshots() {
        let mut f = fixture(&EMPTY, &EMPTY);
        for name in [
            "a\nb",
            "a\u{061c}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{202e}",
            "a\u{2066}",
        ] {
            f.nodes[1].name = name;
            assert_eq!(
                f.plan(),
                Err(MoveError::Hierarchy(HierarchyError::InvalidName))
            );
        }
        let nodes = vec![f.nodes[0]; MAX_NODES + 1];
        assert_eq!(
            plan_section_move(OWNER, &nodes, f.section, f.destination, f.request),
            Err(MoveError::Hierarchy(HierarchyError::NodeLimit))
        );
    }

    #[test]
    fn empty_private_move_preserves_restrictions_at_zero_quota() -> Result<(), MoveError> {
        let mut f = fixture(&EMPTY, &EMPTY);
        f.nodes[0].kind = Root { shared: false };
        f.nodes[3].kind = Root { shared: false };
        f.section.protection = Protection::Locked;
        f.section.policy = Policy::Retention;
        let zero = Usage { pages: 0, bytes: 0 };
        f.section.usage = zero;
        f.destination.used = zero;
        f.destination.limits = zero;
        let plan = f.plan()?;
        assert_eq!(plan.destination_after, zero);
        assert_eq!(plan.protection_after, Protection::Locked);
        assert_eq!(plan.audit.policy, Policy::Retention);
        assert!(!plan.audit.source_shared && !plan.audit.destination_shared);
        f.nodes[3].kind = Root { shared: true };
        assert_eq!(f.plan(), Err(MoveError::ProtectedExpansion));
        Ok(())
    }

    #[test]
    fn rejects_quota_excess_and_overflow_independently() {
        let mut f = fixture(&EMPTY, &EMPTY);
        f.destination.limits.pages = 4;
        assert_eq!(f.plan(), Err(MoveError::PageQuota));
        f.destination.limits.pages = u64::MAX;
        f.destination.used.pages = u64::MAX;
        assert_eq!(f.plan(), Err(MoveError::PageQuota));
        f.destination.used.pages = 3;
        f.destination.limits.bytes = 499;
        assert_eq!(f.plan(), Err(MoveError::ByteQuota));
        f.destination.limits.bytes = u64::MAX;
        f.destination.used.bytes = u64::MAX;
        assert_eq!(f.plan(), Err(MoveError::ByteQuota));
        f.section.usage = Usage { pages: 0, bytes: 0 };
        f.destination.limits.bytes = 0;
        assert_eq!(f.plan(), Err(MoveError::ByteQuota));
    }
}
