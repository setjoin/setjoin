//! Cross-notebook section moves and copies. Supply both complete live trees,
//! access decisions and effective section restrictions from trusted storage
//! after Notes admission. Only the operation and request are client choices.
//! Recheck under the write transaction. This preflight reserves no space,
//! transfers no grants and never allocates a section ID.
#![forbid(unsafe_code)]

use crate::canonical::TITLE_MAX;
use crate::hierarchy_cycle_guard::{Id, Node, NodeKind, OwnerScope, MAX_NODES};
use crate::recovery::{Policy, Protection};
use crate::section_move_guard::{
    plan_section_move, Destination, MoveRequest, Notebook, NotebookVersion, Section, Usage,
};
use crate::section_password_lock::MAX_IDLE_TTL;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Move,
    Copy,
}

/// A current structural write decision for the direct owner. Page editing
/// rights, share links and delegated access cannot issue this grant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct WriteGrant {
    pub actor: OwnerScope,
    pub notebook: NotebookVersion,
}

/// Verified session evidence from the source password gate. Use the latest
/// successful unlock or renewal and its exclusive deadline, in seconds from
/// the same trusted monotonic origin as the password gate.
/// Discard on revocation, manual lock, credential change or session loss.
#[derive(Clone, Copy)]
pub struct UnlockProof {
    pub source: WriteGrant,
    pub section_id: Id,
    pub tree_version: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Access {
    pub actor: OwnerScope,
    /// Active, entitled, non-guest direct user with Notes enabled.
    pub eligible: bool,
    /// Missing, revoked or read-only access must resolve to None on that side.
    pub source_write: Option<WriteGrant>,
    pub destination_write: Option<WriteGrant>,
    pub unlock: Option<UnlockProof>,
    /// Current monotonic second from the password gate's clock.
    pub now: i64,
}

/// Uniform across missing resources, ACLs, locks, policy, hierarchy and quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct TransferPlan {
    pub operation: Operation,
    pub destination_after: Usage,
    /// A protected destination always starts locked, even for a copy.
    pub protection_after: Protection,
}

impl Access {
    fn covers(
        &self,
        grant: Option<WriteGrant>,
        live: Notebook<'_>,
        requested: NotebookVersion,
    ) -> bool {
        let expected = WriteGrant {
            actor: self.actor,
            notebook: requested,
        };
        self.actor == live.scope
            && requested.id != [0; 16]
            && requested.acl_version >= 0
            && requested == live.version
            && grant == Some(expected)
    }

    fn may_write(
        &self,
        section: Section<'_>,
        target: Destination<'_>,
        request: MoveRequest,
    ) -> bool {
        self.eligible
            && self.now >= 0
            && self.actor.tenant > 0
            && self.actor.owner > 0
            && request.operation_id != [0; 16]
            && section.id != [0; 16]
            && section.id == request.section_id
            && section.tree_version > 0
            && section.tree_version == request.tree_version
            && request.destination_parent != [0; 16]
            && request.source.id != request.destination.id
            && self.covers(self.source_write, section.notebook, request.source)
            && self.covers(self.destination_write, target.notebook, request.destination)
    }

    fn unlocked(&self, section: Section<'_>) -> bool {
        match (section.protection, self.unlock) {
            (Protection::Open, None) => true,
            (Protection::UnlockedFor(user), Some(proof)) => {
                user == self.actor.owner
                    && Some(proof.source) == self.source_write
                    && proof.section_id == section.id
                    && proof.tree_version == section.tree_version
                    && proof.issued_at >= 0
                    && proof.issued_at <= self.now
                    && self.now < proof.expires_at
                    && proof
                        .expires_at
                        .checked_sub(proof.issued_at)
                        .and_then(|secs| u64::try_from(secs).ok())
                        .is_some_and(|secs| secs <= MAX_IDLE_TTL.as_secs())
            }
            _ => false,
        }
    }
}

fn safe_name(name: &str) -> bool {
    name.len() <= TITLE_MAX * 4
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
        })
}

/// Check both structural grants before inspecting protection or usage. Supply
/// the most restrictive policy across the section and all its pages. An unlock
/// never overrides a hold. A copy leaves the source intact and needs a fresh ID
/// at commit, with the same name and destination charge as a move.
pub fn check_section_move_acl(
    access: &Access,
    operation: Operation,
    nodes: &[Node<'_>],
    section: Section<'_>,
    destination: Destination<'_>,
    request: MoveRequest,
) -> Result<TransferPlan, Denied> {
    if !access.may_write(section, destination, request)
        || nodes.len() > MAX_NODES
        || (operation == Operation::Copy && nodes.len() == MAX_NODES)
        || nodes.iter().any(|node| {
            node.scope != access.actor
                || (matches!(node.kind, NodeKind::Notebook { .. })
                    && node.id != request.source.id
                    && node.id != request.destination.id)
        })
    {
        return Err(Denied);
    }
    if section.policy != Policy::Clear
        || !access.unlocked(section)
        || destination
            .used
            .pages
            .checked_add(section.usage.pages)
            .is_none()
        || destination
            .used
            .bytes
            .checked_add(section.usage.bytes)
            .is_none()
        || nodes.iter().any(|node| !safe_name(node.name))
    {
        return Err(Denied);
    }

    // Sections are leaves and the two roots are distinct. Validating the
    // original and reparented layouts therefore checks all edges and sibling
    // names a copy would introduce too. Keep the planner's real-root checks,
    // audience confirmation, personal-tag isolation and inclusive quotas.
    let plan = plan_section_move(access.actor, nodes, section, destination, request)
        .map_err(|_| Denied)?;
    Ok(TransferPlan {
        operation,
        destination_after: plan.destination_after,
        protection_after: plan.protection_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hierarchy_cycle_guard::MAX_DEPTH;
    use crate::recovery::Grants;
    use NodeKind::{Notebook as Root, SectionGroup};

    const ACTOR: OwnerScope = OwnerScope {
        tenant: 7,
        owner: 11,
    };
    const SOURCE: NotebookVersion = NotebookVersion {
        id: [1; 16],
        acl_version: 3,
    };
    const TARGET: NotebookVersion = NotebookVersion {
        id: [2; 16],
        acl_version: 9,
    };
    const WRITE: WriteGrant = WriteGrant {
        actor: ACTOR,
        notebook: SOURCE,
    };
    const PROOF: UnlockProof = UnlockProof {
        source: WRITE,
        section_id: [3; 16],
        tree_version: 6,
        issued_at: 100,
        expires_at: 120,
    };
    const BOTH: [Operation; 2] = [Operation::Move, Operation::Copy];
    static EMPTY: Grants = Grants::new();

    struct Fixture<'a> {
        access: Access,
        nodes: Vec<Node<'a>>,
        section: Section<'a>,
        destination: Destination<'a>,
        request: MoveRequest,
    }

    fn node(id: u8, parent: Option<u8>, kind: NodeKind, name: &str) -> Node<'_> {
        Node {
            id: [id; 16],
            scope: ACTOR,
            kind,
            parent: parent.map(|id| [id; 16]),
            name,
            personal_tag_owner: None,
        }
    }

    fn fixture<'a>() -> Fixture<'a> {
        let book = |version| Notebook {
            scope: ACTOR,
            version,
            grants: &EMPTY,
        };
        Fixture {
            access: Access {
                actor: ACTOR,
                eligible: true,
                source_write: Some(WRITE),
                destination_write: Some(WriteGrant {
                    notebook: TARGET,
                    ..WRITE
                }),
                unlock: None,
                now: 110,
            },
            nodes: vec![
                node(1, None, Root { shared: false }, "Source"),
                node(2, None, Root { shared: false }, "Target"),
                node(3, Some(4), NodeKind::Section, "Private title"),
                node(4, Some(1), SectionGroup, "Current"),
                node(5, Some(2), SectionGroup, "Past"),
            ],
            section: Section {
                notebook: book(SOURCE),
                id: PROOF.section_id,
                tree_version: PROOF.tree_version,
                protection: Protection::Open,
                policy: Policy::Clear,
                usage: Usage {
                    pages: 3,
                    bytes: 100,
                },
            },
            destination: Destination {
                notebook: book(TARGET),
                used: Usage {
                    pages: 2,
                    bytes: 300,
                },
                limits: Usage {
                    pages: 5,
                    bytes: 400,
                },
            },
            request: MoveRequest {
                operation_id: [10; 16],
                section_id: PROOF.section_id,
                tree_version: PROOF.tree_version,
                source: SOURCE,
                destination: TARGET,
                destination_parent: [5; 16],
                confirm_expansion: false,
            },
        }
    }

    impl Fixture<'_> {
        fn check(&self, op: Operation) -> Result<TransferPlan, Denied> {
            check_section_move_acl(
                &self.access,
                op,
                &self.nodes,
                self.section,
                self.destination,
                self.request,
            )
        }

        fn denied(&self) {
            for op in BOTH {
                assert_eq!(self.check(op), Err(Denied));
            }
        }

        fn allowed(&self, protection_after: Protection) {
            for operation in BOTH {
                assert_eq!(
                    self.check(operation),
                    Ok(TransferPlan {
                        operation,
                        destination_after: self.destination.limits,
                        protection_after,
                    })
                );
            }
        }
    }

    #[test]
    fn both_writes_are_required_even_for_copies_and_denials_reveal_nothing() {
        let mut f = fixture();
        f.allowed(Protection::Open);
        let access = f.access;
        for invalid in [
            Access {
                eligible: false,
                ..access
            },
            Access { now: -1, ..access },
            Access {
                source_write: None,
                ..access
            },
            Access {
                destination_write: None,
                ..access
            },
            Access {
                source_write: access.destination_write,
                ..access
            },
            Access {
                destination_write: access.source_write,
                ..access
            },
            Access {
                source_write: Some(WriteGrant {
                    notebook: NotebookVersion {
                        acl_version: 2,
                        ..SOURCE
                    },
                    ..WRITE
                }),
                ..access
            },
            Access {
                destination_write: Some(WriteGrant {
                    actor: OwnerScope { owner: 12, ..ACTOR },
                    notebook: TARGET,
                }),
                ..access
            },
        ] {
            f.access = invalid;
            f.denied();
        }
        f.section.policy = Policy::LegalHold;
        f.section.protection = Protection::Locked;
        f.destination.used.bytes = u64::MAX;
        assert_eq!(format!("{:?}", f.check(Operation::Copy)), "Err(Denied)");
    }

    #[test]
    fn tenant_owner_and_actual_tree_roots_must_match() {
        for foreign in [
            OwnerScope { tenant: 8, ..ACTOR },
            OwnerScope { owner: 12, ..ACTOR },
        ] {
            let mut f = fixture();
            f.section.notebook.scope = foreign;
            f.denied();
            let mut f = fixture();
            f.destination.notebook.scope = foreign;
            f.denied();
            let mut f = fixture();
            f.nodes[2].scope = foreign;
            f.denied();
        }
        let mut f = fixture();
        let request = f.request;
        for invalid in [
            MoveRequest {
                section_id: [6; 16],
                ..request
            },
            MoveRequest {
                tree_version: 7,
                ..request
            },
            MoveRequest {
                source: TARGET,
                destination: SOURCE,
                ..request
            },
            MoveRequest {
                destination_parent: [4; 16],
                ..request
            },
            MoveRequest {
                destination_parent: [0; 16],
                ..request
            },
        ] {
            f.request = invalid;
            f.denied();
        }
        f.request = request;
        f.nodes[3].parent = Some(TARGET.id);
        f.denied();
    }

    #[test]
    fn root_destination_requires_a_distinct_current_notebook() {
        let mut f = fixture();
        f.request.destination_parent = TARGET.id;
        f.allowed(Protection::Open);
        f.request.destination.acl_version = 8;
        f.denied();
        f.request.destination = SOURCE;
        f.request.destination_parent = SOURCE.id;
        f.destination.notebook = f.section.notebook;
        f.access.destination_write = f.access.source_write;
        f.denied();
    }

    #[test]
    fn only_current_scoped_unlocks_pass_and_no_unlock_releases_a_hold() {
        let mut f = fixture();
        f.section.protection = Protection::Locked;
        f.denied();
        f.access.unlock = Some(PROOF);
        f.denied();
        f.section.protection = Protection::UnlockedFor(12);
        f.denied();
        f.section.protection = Protection::UnlockedFor(ACTOR.owner);
        f.allowed(Protection::Locked);
        for policy in [Policy::LegalHold, Policy::Retention] {
            f.section.policy = policy;
            f.denied();
            let mut open = fixture();
            open.section.policy = policy;
            open.denied();
        }
        f.section.policy = Policy::Clear;
        f.access.unlock = None;
        f.denied();
        for invalid in [
            UnlockProof {
                issued_at: -1,
                ..PROOF
            },
            UnlockProof {
                issued_at: 111,
                ..PROOF
            },
            UnlockProof {
                expires_at: 110,
                ..PROOF
            },
            UnlockProof {
                expires_at: i64::MAX,
                ..PROOF
            },
            UnlockProof {
                source: WriteGrant {
                    notebook: TARGET,
                    ..WRITE
                },
                ..PROOF
            },
            UnlockProof {
                section_id: [6; 16],
                ..PROOF
            },
            UnlockProof {
                tree_version: 5,
                ..PROOF
            },
        ] {
            f.access.unlock = Some(invalid);
            f.denied();
        }
    }

    #[test]
    fn expansion_still_requires_confirmation_and_never_bypasses_password_policy() {
        let mut f = fixture();
        f.nodes[1].kind = Root { shared: true };
        f.denied();
        f.request.confirm_expansion = true;
        f.allowed(Protection::Open);
        f.section.protection = Protection::UnlockedFor(ACTOR.owner);
        f.access.unlock = Some(PROOF);
        f.denied();
    }

    #[test]
    fn denies_self_parent_cycles_missing_edges_duplicates_and_non_sections() {
        let mut f = fixture();
        f.request.destination_parent = f.section.id;
        f.denied();
        let mut f = fixture();
        f.nodes[3].parent = Some([5; 16]);
        f.nodes[4].parent = Some([4; 16]);
        f.denied();
        let mut f = fixture();
        f.nodes[4].parent = Some([6; 16]);
        f.denied();
        let mut f = fixture();
        f.nodes.push(f.nodes[2]);
        f.denied();
        let mut f = fixture();
        f.nodes[2].kind = SectionGroup;
        f.denied();
    }

    #[test]
    fn resulting_depth_counts_the_notebook_groups_and_section() {
        let mut f = fixture();
        for (level, id) in (3..=MAX_DEPTH).zip(6u8..) {
            let mut group = node(id, None, SectionGroup, "Nested");
            group.parent = Some(f.request.destination_parent);
            f.request.destination_parent = group.id;
            f.nodes.push(group);
            if level == MAX_DEPTH {
                f.denied();
            } else {
                f.allowed(Protection::Open);
            }
        }
    }

    #[test]
    fn copy_requires_room_for_one_more_node() {
        let names: Vec<_> = (0..MAX_NODES).map(|n| format!("Group {n}")).collect();
        let mut f = fixture();
        for (i, name) in names.iter().enumerate().skip(f.nodes.len()) {
            let mut group = node(6, Some(2), SectionGroup, name);
            group.id = (i as u128).to_be_bytes();
            f.nodes.push(group);
        }
        assert!(f.check(Operation::Move).is_ok());
        assert_eq!(f.check(Operation::Copy), Err(Denied));
        f.nodes.push(node(6, Some(2), SectionGroup, "Too many"));
        f.denied();
    }

    #[test]
    fn rejects_unsafe_names_and_sibling_collisions() {
        for bad in "\t\r\n\u{00ad}\u{034f}\u{061c}\u{180e}\u{200b}\u{2028}\u{2029}\u{202e}\u{2066}\u{feff}\u{e0001}\u{e007f}".chars() {
            let name = format!("A{bad}B");
            let mut f = fixture();
            f.nodes[2].name = &name;
            f.denied();
        }
        let mut f = fixture();
        f.nodes
            .push(node(6, Some(5), NodeKind::Section, "PRIVATE TITLE"));
        f.denied();
    }

    #[test]
    fn quotas_are_inclusive_and_overflow_is_never_free() {
        let mut f = fixture();
        f.allowed(Protection::Open);
        f.destination.limits.pages = 4;
        f.denied();
        f.destination.limits.pages = 5;
        f.destination.limits.bytes = 399;
        f.denied();
        f.destination.limits = Usage {
            pages: u64::MAX,
            bytes: u64::MAX,
        };
        f.destination.used.bytes = u64::MAX;
        f.denied();
        f.destination.used = Usage {
            pages: u64::MAX,
            bytes: 0,
        };
        f.denied();
    }
}
