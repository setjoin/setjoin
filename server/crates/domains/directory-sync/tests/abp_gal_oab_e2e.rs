//! Resolve a fresh directory view for each GAL page and offline export (#1566, #1558).

use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_directory_sync::{
    abp_assignment_guard::{AbpAssignmentGuard, Denial as AssignmentDenial, MailboxAssignment},
    abp_gal_segmentation_guard::{
        AbpGalSegmentationGuard, Binding, Denial, LiveAssignment, Protocol, Recipient,
    },
    abp_segmentation::{
        AddressBookPolicy, AddressList, DirectoryObject, ListKind, ObjectKind, MAX_ADDRESS_LISTS,
        MAX_MEMBERSHIPS, MAX_POLICY_NAME_BYTES,
    },
    opath_filter,
};
use setjoin_http_wire::oab_binpatch::Scope;

const REVISION: Generation = Generation(42);
const SALES: Scope = Scope {
    tenant_id: 7,
    abp_id: 11,
};
const SUPPORT: Scope = Scope {
    abp_id: 12,
    ..SALES
};
const GAL: i64 = 101;
const BOOK: i64 = 102;
const EXPORT: Protocol = Protocol::Oab {
    publication: SALES,
    book_id: BOOK,
};
const PROTOCOLS: [Protocol; 4] = [Protocol::Ldap, Protocol::Nspi, Protocol::Eas, EXPORT];

fn viewer() -> MailboxAssignment {
    MailboxAssignment {
        tenant_id: SALES.tenant_id,
        user_id: ActorId::new(23).unwrap(),
        abp_id: Some(SALES.abp_id),
        hidden_from_address_lists: false,
        disabled: false,
    }
}

struct Catalog {
    policies: [AddressBookPolicy; 2],
    lists: Vec<AddressList>,
}

impl Catalog {
    fn new() -> Self {
        let policies =
            [(SALES, "Sales"), (SUPPORT, "Support")].map(|(scope, name)| AddressBookPolicy {
                id: scope.abp_id,
                tenant_id: scope.tenant_id,
                name: name.into(),
                global_address_list_id: GAL,
                offline_address_book_id: BOOK,
                room_list_id: 103,
                address_list_ids: [104].into(),
            });
        let mut lists = [
            (GAL, ListKind::GlobalAddressList),
            (BOOK, ListKind::OfflineAddressBook),
            (103, ListKind::RoomList),
            (104, ListKind::AddressList),
        ]
        .map(|(id, kind)| AddressList {
            id,
            tenant_id: SALES.tenant_id,
            kind,
            enabled: true,
            filter: Default::default(),
        });
        lists[0].filter.recipient_filter =
            Some(opath_filter::parse("Company -eq 'North'").unwrap());
        lists[1].filter.country = Some("Canada".into());
        Self {
            policies,
            lists: lists.into(),
        }
    }

    fn directory(&self, generation: Generation) -> AbpAssignmentGuard<'_> {
        AbpAssignmentGuard::new(
            SALES.tenant_id,
            generation,
            &[viewer()],
            &self.policies,
            &self.lists,
        )
        .unwrap()
    }
}

fn current(directory: &AbpAssignmentGuard<'_>, generation: Generation) -> LiveAssignment {
    let assignment = directory
        .resolve(SALES.tenant_id, viewer().user_id, generation, None)
        .unwrap()
        .snapshot();
    LiveAssignment {
        binding: Binding {
            assignment,
            mailbox_id: MailboxId::new(29).unwrap(),
            company_id: 31,
            assignment_generation: Generation(5),
            policy_generation: Generation(9),
        },
        revoked: false,
        policy_enabled: true,
    }
}

fn mailbox(id: i64) -> DirectoryObject {
    DirectoryObject {
        id,
        tenant_id: SALES.tenant_id,
        object_kind: ObjectKind::Mailbox,
        hidden_from_address_lists: false,
        department: None,
        company: Some("North".into()),
        office: None,
        country: Some("Canada".into()),
        custom_attributes: Default::default(),
        membership_list_ids: [GAL, BOOK].into(),
    }
}

fn sales_recipient(object: &DirectoryObject) -> Recipient<'_> {
    Recipient {
        object,
        company_id: 31,
        abp_id: Some(SALES.abp_id),
        directory_generation: REVISION,
        disabled: false,
        revoked: false,
    }
}

fn dispatch(
    directory: &AbpAssignmentGuard<'_>,
    saved: &Binding,
    live: Option<&LiveAssignment>,
    protocol: Protocol,
    rows: &[Recipient<'_>],
) -> Result<Vec<i64>, Denial> {
    let guard = AbpGalSegmentationGuard::resolve(directory, saved, live, protocol)?;
    Ok(rows
        .iter()
        .filter(|row| guard.allows(row))
        .map(|row| row.object.id)
        .collect())
}

#[test]
fn gal_pages_and_repeated_exports_preserve_every_eligible_row_in_source_order() {
    let catalog = Catalog::new();
    let directory = catalog.directory(REVISION);
    let live = current(&directory, REVISION);
    let mut objects = [91, 16, 74, 27, 53, 62, 38].map(mailbox);
    objects[1].membership_list_ids.remove(&GAL);
    objects[2].membership_list_ids.remove(&BOOK);
    objects[3].company = Some("South".into());
    objects[4].country = Some("France".into());
    objects[5].hidden_from_address_lists = true;
    let rows = objects.each_ref().map(sales_recipient);
    for protocol in [Protocol::Ldap, Protocol::Nspi, Protocol::Eas] {
        let mut ids = Vec::new();
        for page in rows.chunks(3) {
            ids.extend(dispatch(&directory, &live.binding, Some(&live), protocol, page).unwrap());
        }
        assert_eq!(ids, [91, 74, 53, 38]);
    }
    let exported = dispatch(&directory, &live.binding, Some(&live), EXPORT, &rows);
    assert_eq!(exported, Ok(vec![91, 38]));

    // Rebuilding the same revision in a different catalog order must replay identically.
    let mut reordered = Catalog::new();
    reordered.policies.reverse();
    reordered.lists.reverse();
    let rebuilt = reordered.directory(REVISION);
    let refreshed = current(&rebuilt, REVISION);
    assert_eq!(
        dispatch(&rebuilt, &live.binding, Some(&refreshed), EXPORT, &rows),
        exported
    );
}

#[test]
fn matching_list_ids_and_display_attributes_do_not_grant_scope() {
    let catalog = Catalog::new();
    let directory = catalog.directory(REVISION);
    let live = current(&directory, REVISION);
    let local = mailbox(1);
    let foreign = DirectoryObject {
        tenant_id: 8,
        ..mailbox(2)
    };
    let valid = sales_recipient(&local);
    let excluded = [
        sales_recipient(&foreign),
        Recipient {
            company_id: 32,
            ..valid
        },
        Recipient {
            abp_id: Some(SUPPORT.abp_id),
            ..valid
        },
        Recipient {
            abp_id: None,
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
        Recipient {
            directory_generation: Generation(41),
            ..valid
        },
    ];
    for protocol in PROTOCOLS {
        let guard =
            AbpGalSegmentationGuard::resolve(&directory, &live.binding, Some(&live), protocol)
                .unwrap();
        assert!(guard.allows(&valid));
        for (index, row) in excluded.iter().enumerate() {
            assert!(!guard.allows(row), "excluded row {index} was visible");
        }
    }
    for (publication, book_id) in [
        (
            Scope {
                tenant_id: 8,
                ..SALES
            },
            BOOK,
        ),
        (SUPPORT, BOOK),
        (SALES, GAL),
    ] {
        let protocol = Protocol::Oab {
            publication,
            book_id,
        };
        assert_eq!(
            dispatch(&directory, &live.binding, Some(&live), protocol, &[]),
            Err(Denial::BindingMismatch)
        );
    }
}

#[test]
fn revocation_and_policy_disablement_take_precedence_over_continuation_mismatch() {
    let catalog = Catalog::new();
    let directory = catalog.directory(REVISION);
    let object = mailbox(1);
    let rows = [sales_recipient(&object)];
    for protocol in PROTOCOLS {
        let mut live = current(&directory, REVISION);
        let saved = live.binding;
        let resume = |evidence: Option<&LiveAssignment>| {
            dispatch(&directory, &saved, evidence, protocol, &rows)
        };
        assert_eq!(resume(Some(&live)), Ok(vec![1]));
        assert_eq!(resume(None), Err(Denial::Unavailable));
        live.binding.assignment_generation = Generation(0);
        assert_eq!(resume(Some(&live)), Err(Denial::Unavailable));
        live.binding.assignment_generation = Generation(6);
        live.revoked = true;
        assert_eq!(resume(Some(&live)), Err(Denial::Unavailable));
        live.revoked = false;
        assert_eq!(resume(Some(&live)), Err(Denial::BindingMismatch));

        let restored = live.binding;
        live.binding.policy_generation = Generation(10);
        live.policy_enabled = false;
        assert_eq!(
            dispatch(&directory, &restored, Some(&live), protocol, &rows),
            Err(Denial::Unavailable)
        );
        live.policy_enabled = true;
        assert_eq!(
            dispatch(&directory, &restored, Some(&live), protocol, &rows),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            dispatch(&directory, &live.binding, Some(&live), protocol, &rows),
            Ok(vec![1])
        );
    }
}

#[test]
fn reassignment_expires_old_pages_and_publications_even_when_the_book_is_shared() {
    let catalog = Catalog::new();
    let mut directory = catalog.directory(REVISION);
    let sales = current(&directory, REVISION);
    let moved = MailboxAssignment {
        abp_id: Some(SUPPORT.abp_id),
        ..viewer()
    };
    let next = directory.update(REVISION, moved).unwrap();
    assert_eq!(next, Generation(43));
    let mut support = current(&directory, next);
    support.binding.assignment_generation = Generation(6);
    for protocol in PROTOCOLS {
        assert_eq!(
            dispatch(&directory, &sales.binding, Some(&sales), protocol, &[]),
            Err(Denial::Unavailable)
        );
        assert_eq!(
            dispatch(&directory, &sales.binding, Some(&support), protocol, &[]),
            Err(Denial::BindingMismatch)
        );
    }
    let object = mailbox(5);
    let recipient = Recipient {
        abp_id: Some(SUPPORT.abp_id),
        ..sales_recipient(&object)
    };
    let refreshed = Recipient {
        directory_generation: next,
        ..recipient
    };
    let export = |protocol| {
        dispatch(
            &directory,
            &support.binding,
            Some(&support),
            protocol,
            &[recipient, refreshed],
        )
    };
    assert_eq!(export(EXPORT), Err(Denial::BindingMismatch));
    assert_eq!(
        export(Protocol::Oab {
            publication: SUPPORT,
            book_id: BOOK
        }),
        Ok(vec![5])
    );
}

#[test]
fn membership_overflow_excludes_the_whole_row_without_losing_later_recipients() {
    let catalog = Catalog::new();
    let directory = catalog.directory(REVISION);
    let live = current(&directory, REVISION);
    let mut full = mailbox(1);
    full.membership_list_ids
        .extend((1000_i64..).take(MAX_MEMBERSHIPS - 2));
    assert_eq!(full.membership_list_ids.len(), MAX_MEMBERSHIPS);
    let mut oversized = full.clone();
    oversized.id = 2;
    // Both required memberships would survive truncation to the first allowed IDs.
    oversized.membership_list_ids.insert(i64::MAX);
    let last = mailbox(i64::MAX);
    let rows = [&full, &oversized, &last].map(sales_recipient);
    for protocol in PROTOCOLS {
        assert_eq!(
            dispatch(&directory, &live.binding, Some(&live), protocol, &rows),
            Ok(vec![1, i64::MAX])
        );
    }
}

#[test]
fn an_oversized_policy_cannot_resolve_as_its_valid_prefix() {
    let mut catalog = Catalog::new();
    let template = catalog.lists[3].clone();
    for id in (105_i64..).take(MAX_ADDRESS_LISTS - 1) {
        catalog.policies[0].address_list_ids.insert(id);
        catalog.lists.push(AddressList {
            id,
            ..template.clone()
        });
    }
    catalog.policies[0].name = "é".repeat(MAX_POLICY_NAME_BYTES / 2);
    assert_eq!(catalog.policies[0].name.len(), MAX_POLICY_NAME_BYTES);
    let live = current(&catalog.directory(REVISION), REVISION);
    let resolve = |catalog: &Catalog| {
        dispatch(
            &catalog.directory(REVISION),
            &live.binding,
            Some(&live),
            EXPORT,
            &[],
        )
    };
    assert_eq!(resolve(&catalog), Ok(vec![]));
    catalog.policies[0].name.push('B');
    assert_eq!(resolve(&catalog), Err(Denial::Unavailable));
    assert_eq!(catalog.policies[0].name.pop(), Some('B'));
    catalog.policies[0].address_list_ids.insert(i64::MAX);
    catalog.lists.push(AddressList {
        id: i64::MAX,
        ..template
    });
    assert_eq!(resolve(&catalog), Err(Denial::Unavailable));
}

#[test]
fn final_generation_allows_identical_updates_but_overflow_permanently_closes_access() {
    let catalog = Catalog::new();
    let before = Generation(u64::MAX - 1);
    let mut directory = catalog.directory(before);
    let moved = MailboxAssignment {
        abp_id: Some(SUPPORT.abp_id),
        ..viewer()
    };
    let last = directory.update(before, moved).unwrap();
    assert_eq!(last, Generation(u64::MAX));
    assert_eq!(directory.update(last, moved), Ok(last));
    let live = current(&directory, last);
    let protocol = Protocol::Oab {
        publication: SUPPORT,
        book_id: BOOK,
    };
    assert_eq!(
        dispatch(&directory, &live.binding, Some(&live), protocol, &[]),
        Ok(vec![])
    );
    for replacement in [viewer(), moved] {
        assert_eq!(
            directory.update(last, replacement),
            Err(AssignmentDenial::GenerationExhausted)
        );
        assert_eq!(
            dispatch(&directory, &live.binding, Some(&live), protocol, &[]),
            Err(Denial::Unavailable)
        );
    }
}
