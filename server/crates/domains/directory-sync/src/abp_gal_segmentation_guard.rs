//! EX13-18 (#1566). Resolve once per operation, including each page or OAB export.
//! Keep the same read fence through dispatch. All scopes and revisions come from
//! authenticated server state. Never retry a denial against an unrestricted GAL.

use crate::abp_assignment_guard::{AbpAssignmentGuard, AssignmentSnapshot, ResolvedAssignment};
use crate::abp_segmentation::DirectoryObject;
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_http_wire::oab_binpatch::Scope;

/// Capture at enqueue. Preserve the original revisions across continuations, even
/// if a revoked assignment was restored with the same policy and list IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub assignment: AssignmentSnapshot,
    pub mailbox_id: MailboxId,
    pub company_id: i64,
    pub assignment_generation: Generation,
    pub policy_generation: Generation,
}

/// Independently load the unique assignment for the authenticated mailbox owner.
/// Supply None for missing or ambiguous evidence, including a detached mailbox.
#[derive(Clone, Copy)]
pub struct LiveAssignment {
    pub binding: Binding,
    pub revoked: bool,
    pub policy_enabled: bool,
}

#[derive(Clone, Copy)]
pub enum Protocol {
    Ldap,
    Nspi,
    Eas,
    /// Use the publication's own scope, even when policies share a book.
    Oab {
        publication: Scope,
        book_id: i64,
    },
}

/// Preserve the recipient's original scope. The display attribute
/// `DirectoryObject::company` is only an OPATH input.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub object: &'a DirectoryObject,
    pub company_id: i64,
    pub abp_id: Option<i64>,
    pub directory_generation: Generation,
    pub disabled: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Unavailable,
    BindingMismatch,
}

pub struct AbpGalSegmentationGuard<'a> {
    resolved: ResolvedAssignment<'a>,
    company_id: i64,
    protocol: Protocol,
}

impl<'a> AbpGalSegmentationGuard<'a> {
    /// For a fresh request use the authenticated binding. On reuse compare the
    /// saved binding with a fresh lookup, including assignment and policy revisions.
    pub fn resolve(
        directory: &'a AbpAssignmentGuard<'_>,
        expected: &Binding,
        live: Option<&'a LiveAssignment>,
        protocol: Protocol,
    ) -> Result<Self, Denial> {
        let live = live.ok_or(Denial::Unavailable)?;
        let current = &live.binding;
        if live.revoked
            || !live.policy_enabled
            || current.company_id <= 0
            || current.assignment_generation == Generation(0)
            || current.policy_generation == Generation(0)
        {
            return Err(Denial::Unavailable);
        }
        if current != expected {
            return Err(Denial::BindingMismatch);
        }

        let key = current.assignment;
        let resolved = directory
            .resolve(key.tenant_id, key.user_id, key.generation, Some(key))
            .map_err(|_| Denial::Unavailable)?;
        if let Protocol::Oab {
            publication,
            book_id,
        } = protocol
        {
            if publication.tenant_id != key.tenant_id
                || publication.abp_id != key.abp_id
                || book_id != key.oab_id
            {
                return Err(Denial::BindingMismatch);
            }
        }
        Ok(Self {
            resolved,
            company_id: current.company_id,
            protocol,
        })
    }

    /// Apply before matching, counting, paging or projecting any recipient.
    /// Treat every excluded row as absent.
    #[must_use]
    pub fn allows(&self, recipient: &Recipient<'_>) -> bool {
        let key = self.resolved.snapshot();
        if recipient.disabled
            || recipient.revoked
            || recipient.company_id != self.company_id
            || recipient.abp_id != Some(key.abp_id)
            || recipient.directory_generation != key.generation
        {
            return false;
        }
        let segment = self.resolved.segment();
        match self.protocol {
            Protocol::Ldap | Protocol::Nspi | Protocol::Eas => !segment
                .filter_gal(std::slice::from_ref(recipient.object))
                .is_empty(),
            Protocol::Oab {
                publication,
                book_id,
            } => segment.can_view_oab(publication, book_id, recipient.object),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abp_assignment_guard::MailboxAssignment;
    use crate::abp_segmentation::{AddressBookPolicy, AddressList, ListKind, ObjectKind};
    use setjoin_contracts::ids::ActorId;

    const REVISION: Generation = Generation(7);
    const PUBLICATION: Scope = Scope {
        tenant_id: 1,
        abp_id: 10,
    };
    const PROTOCOLS: [Protocol; 4] = [
        Protocol::Ldap,
        Protocol::Nspi,
        Protocol::Eas,
        Protocol::Oab {
            publication: PUBLICATION,
            book_id: 101,
        },
    ];

    struct Catalog {
        viewer: MailboxAssignment,
        policies: Vec<AddressBookPolicy>,
        lists: [AddressList; 4],
    }

    impl Catalog {
        fn new() -> Self {
            Self {
                viewer: MailboxAssignment {
                    tenant_id: 1,
                    user_id: ActorId::new(2).unwrap(),
                    abp_id: Some(10),
                    hidden_from_address_lists: false,
                    disabled: false,
                },
                policies: vec![AddressBookPolicy {
                    id: 10,
                    tenant_id: 1,
                    name: "North".into(),
                    global_address_list_id: 100,
                    offline_address_book_id: 101,
                    room_list_id: 102,
                    address_list_ids: [103].into(),
                }],
                lists: [
                    (100, ListKind::GlobalAddressList),
                    (101, ListKind::OfflineAddressBook),
                    (102, ListKind::RoomList),
                    (103, ListKind::AddressList),
                ]
                .map(|(id, kind)| AddressList {
                    id,
                    tenant_id: 1,
                    kind,
                    enabled: true,
                    filter: Default::default(),
                }),
            }
        }

        fn directory(&self) -> AbpAssignmentGuard<'_> {
            AbpAssignmentGuard::new(1, REVISION, &[self.viewer], &self.policies, &self.lists)
                .unwrap()
        }
    }

    fn live() -> LiveAssignment {
        LiveAssignment {
            binding: Binding {
                assignment: AssignmentSnapshot {
                    tenant_id: 1,
                    user_id: ActorId::new(2).unwrap(),
                    abp_id: 10,
                    gal_id: 100,
                    oab_id: 101,
                    room_list_id: 102,
                    generation: REVISION,
                },
                mailbox_id: MailboxId::new(3).unwrap(),
                company_id: 4,
                assignment_generation: Generation(5),
                policy_generation: Generation(6),
            },
            revoked: false,
            policy_enabled: true,
        }
    }

    fn object() -> DirectoryObject {
        DirectoryObject {
            id: 42,
            tenant_id: 1,
            object_kind: ObjectKind::Mailbox,
            hidden_from_address_lists: false,
            department: None,
            company: Some("North".into()),
            office: None,
            country: Some("France".into()),
            custom_attributes: Default::default(),
            membership_list_ids: [100, 101].into(),
        }
    }

    fn recipient(object: &DirectoryObject) -> Recipient<'_> {
        Recipient {
            object,
            company_id: 4,
            abp_id: Some(10),
            directory_generation: REVISION,
            disabled: false,
            revoked: false,
        }
    }

    fn assert_denied(
        directory: &AbpAssignmentGuard<'_>,
        expected: &Binding,
        current: Option<&LiveAssignment>,
        denial: Denial,
    ) {
        for protocol in PROTOCOLS {
            assert_eq!(
                AbpGalSegmentationGuard::resolve(directory, expected, current, protocol).err(),
                Some(denial)
            );
        }
    }

    #[test]
    fn all_protocols_require_gal_membership_and_oab_also_requires_book_membership() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let live = live();
        for protocol in PROTOCOLS {
            let guard =
                AbpGalSegmentationGuard::resolve(&directory, &live.binding, Some(&live), protocol)
                    .unwrap();
            for gal in [false, true] {
                for book in [false, true] {
                    let mut row = object();
                    if !gal {
                        row.membership_list_ids.remove(&100);
                    }
                    if !book {
                        row.membership_list_ids.remove(&101);
                    }
                    let visible = gal && (book || !matches!(protocol, Protocol::Oab { .. }));
                    assert_eq!(guard.allows(&recipient(&row)), visible);
                }
            }
        }
    }

    #[test]
    fn missing_revoked_and_disabled_evidence_never_falls_back() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let live = live();
        let revoked = LiveAssignment {
            revoked: true,
            ..live
        };
        let disabled = LiveAssignment {
            policy_enabled: false,
            ..live
        };
        for current in [None, Some(&revoked), Some(&disabled)] {
            assert_denied(&directory, &live.binding, current, Denial::Unavailable);
        }
        for (abp_id, disabled, hidden) in [
            (None, false, false),
            (Some(99), false, false),
            (Some(10), true, false),
            (Some(10), false, true),
        ] {
            let mut changed = Catalog::new();
            changed.viewer.abp_id = abp_id;
            changed.viewer.disabled = disabled;
            changed.viewer.hidden_from_address_lists = hidden;
            assert_denied(
                &changed.directory(),
                &live.binding,
                Some(&live),
                Denial::Unavailable,
            );
        }
    }

    #[test]
    fn missing_and_duplicate_policies_produce_the_same_opaque_denial() {
        let mut catalog = Catalog::new();
        let live = live();
        catalog.policies.push(catalog.policies[0].clone());
        assert_denied(
            &catalog.directory(),
            &live.binding,
            Some(&live),
            Denial::Unavailable,
        );
        catalog.policies.clear();
        assert_denied(
            &catalog.directory(),
            &live.binding,
            Some(&live),
            Denial::Unavailable,
        );
    }

    #[test]
    fn matching_bindings_cannot_authorize_invalid_or_stale_directory_evidence() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let base = live().binding;
        let key = base.assignment;
        for binding in [
            Binding {
                company_id: 0,
                ..base
            },
            Binding {
                company_id: -1,
                ..base
            },
            Binding {
                assignment_generation: Generation(0),
                ..base
            },
            Binding {
                policy_generation: Generation(0),
                ..base
            },
            Binding {
                assignment: AssignmentSnapshot {
                    tenant_id: 2,
                    ..key
                },
                ..base
            },
            Binding {
                assignment: AssignmentSnapshot { abp_id: 11, ..key },
                ..base
            },
            Binding {
                assignment: AssignmentSnapshot { gal_id: 103, ..key },
                ..base
            },
            Binding {
                assignment: AssignmentSnapshot {
                    generation: Generation(8),
                    ..key
                },
                ..base
            },
        ] {
            let current = LiveAssignment { binding, ..live() };
            assert_denied(&directory, &binding, Some(&current), Denial::Unavailable);
        }
    }

    #[test]
    fn a_continuation_cannot_change_owner_mailbox_company_or_revision() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let base = live().binding;
        for binding in [
            Binding {
                mailbox_id: MailboxId::new(30).unwrap(),
                ..base
            },
            Binding {
                company_id: 40,
                ..base
            },
            Binding {
                assignment_generation: Generation(7),
                ..base
            },
            Binding {
                policy_generation: Generation(8),
                ..base
            },
            Binding {
                assignment: AssignmentSnapshot {
                    user_id: ActorId::new(20).unwrap(),
                    ..base.assignment
                },
                ..base
            },
        ] {
            let current = LiveAssignment { binding, ..live() };
            assert_denied(&directory, &base, Some(&current), Denial::BindingMismatch);
        }
    }

    #[test]
    fn restoring_the_same_policy_requires_a_fresh_binding() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let mut current = live();
        let original = current.binding;
        current.revoked = true;
        current.binding.assignment_generation = Generation(6);
        assert_denied(&directory, &original, Some(&current), Denial::Unavailable);
        current.revoked = false;
        current.binding.assignment_generation = Generation(7);
        assert_denied(
            &directory,
            &original,
            Some(&current),
            Denial::BindingMismatch,
        );
        for protocol in PROTOCOLS {
            let guard = AbpGalSegmentationGuard::resolve(
                &directory,
                &current.binding,
                Some(&current),
                protocol,
            )
            .unwrap();
            assert!(guard.allows(&recipient(&object())));
        }
    }

    #[test]
    fn recipient_scope_and_status_narrow_even_identical_memberships() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let live = live();
        let row = object();
        let valid = recipient(&row);
        for protocol in PROTOCOLS {
            let guard =
                AbpGalSegmentationGuard::resolve(&directory, &live.binding, Some(&live), protocol)
                    .unwrap();
            for excluded in [
                Recipient {
                    company_id: 5,
                    ..valid
                },
                Recipient {
                    abp_id: None,
                    ..valid
                },
                Recipient {
                    abp_id: Some(11),
                    ..valid
                },
                Recipient {
                    directory_generation: Generation(6),
                    ..valid
                },
                Recipient {
                    disabled: true,
                    ..valid
                },
                Recipient {
                    revoked: true,
                    ..valid
                },
            ] {
                assert!(!guard.allows(&excluded));
            }
            for excluded in [
                DirectoryObject {
                    tenant_id: 2,
                    ..object()
                },
                DirectoryObject { id: 0, ..object() },
                DirectoryObject {
                    hidden_from_address_lists: true,
                    ..object()
                },
            ] {
                assert!(!guard.allows(&recipient(&excluded)));
            }
            assert!(guard.allows(&valid));
        }
    }

    #[test]
    fn disabled_or_nonmatching_gal_cannot_be_bypassed_by_the_book() {
        let live = live();
        for enabled in [false, true] {
            let mut catalog = Catalog::new();
            catalog.lists[0].enabled = enabled;
            if enabled {
                catalog.lists[0].filter.country = Some("Canada".into());
            }
            let directory = catalog.directory();
            for protocol in PROTOCOLS {
                let guard = AbpGalSegmentationGuard::resolve(
                    &directory,
                    &live.binding,
                    Some(&live),
                    protocol,
                )
                .unwrap();
                assert!(!guard.allows(&recipient(&object())));
            }
        }
    }

    #[test]
    fn publication_scope_is_checked_before_any_recipient_is_read() {
        let catalog = Catalog::new();
        let directory = catalog.directory();
        let live = live();
        for (publication, book_id) in [
            (
                Scope {
                    tenant_id: 2,
                    ..PUBLICATION
                },
                101,
            ),
            (
                Scope {
                    abp_id: 11,
                    ..PUBLICATION
                },
                101,
            ),
            (PUBLICATION, 100),
        ] {
            let protocol = Protocol::Oab {
                publication,
                book_id,
            };
            let result =
                AbpGalSegmentationGuard::resolve(&directory, &live.binding, Some(&live), protocol);
            assert_eq!(result.err(), Some(Denial::BindingMismatch));
        }
    }
}
