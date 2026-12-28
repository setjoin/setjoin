//! Exchange address book segmentation for a trusted directory snapshot (#1566).
//! Resolve the authenticated viewer's live assignment before LDAP, NSPI or EAS
//! search, counting or paging, and before selecting recipients for OAB export.
//! List IDs are tenant-local. Filters can narrow materialized membership only.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use setjoin_http_wire::oab_binpatch::Scope;

use crate::opath_filter::{Attribute, RecipientFilter, MAX_ATTRIBUTE_BYTES, MAX_LITERAL_BYTES};

pub const MAX_POLICY_NAME_BYTES: usize = 256;
pub const MAX_ADDRESS_LISTS: usize = 256;
pub const MAX_MEMBERSHIPS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBookPolicy {
    pub id: i64,
    pub tenant_id: i64,
    pub name: String,
    pub global_address_list_id: i64,
    pub offline_address_book_id: i64,
    pub room_list_id: i64,
    pub address_list_ids: BTreeSet<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    Mailbox,
    SharedMailbox,
    Room,
    Equipment,
    DistributionGroup,
    MailContact,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryObject {
    pub id: i64,
    pub tenant_id: i64,
    pub object_kind: ObjectKind,
    pub hidden_from_address_lists: bool,
    pub department: Option<String>,
    pub company: Option<String>,
    pub office: Option<String>,
    pub country: Option<String>,
    pub custom_attributes: BTreeMap<u8, String>,
    pub membership_list_ids: BTreeSet<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    GlobalAddressList,
    OfflineAddressBook,
    RoomList,
    AddressList,
}

/// All supplied constraints must match. Country and custom attributes are
/// literal comparisons because they are outside the supported OPATH subset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListFilter {
    pub recipient_filter: Option<RecipientFilter>,
    pub country: Option<String>,
    pub custom_attributes: BTreeMap<u8, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressList {
    pub id: i64,
    pub tenant_id: i64,
    pub kind: ListKind,
    pub enabled: bool,
    pub filter: ListFilter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentationError {
    MissingAssignment,
    UnknownPolicy,
    DuplicatePolicy,
    InvalidPolicy,
    UnknownList,
    DuplicateList,
    WrongListKind,
    InvalidFilter,
}

fn valid_text(value: &str, limit: usize) -> bool {
    value.len() <= limit && !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn valid_custom_attributes(attributes: &BTreeMap<u8, String>, limit: usize) -> bool {
    attributes.len() <= 15
        && attributes
            .iter()
            .all(|(key, value)| (1..=15).contains(key) && valid_text(value, limit))
}

impl AddressBookPolicy {
    fn required_lists(&self) -> Result<BTreeMap<i64, ListKind>, SegmentationError> {
        if self.id <= 0
            || self.tenant_id <= 0
            || !valid_text(&self.name, MAX_POLICY_NAME_BYTES)
            || !(1..=MAX_ADDRESS_LISTS).contains(&self.address_list_ids.len())
        {
            return Err(SegmentationError::InvalidPolicy);
        }

        let mut required = BTreeMap::new();
        let address_lists = self
            .address_list_ids
            .iter()
            .map(|&id| (id, ListKind::AddressList));
        for (id, kind) in [
            (self.global_address_list_id, ListKind::GlobalAddressList),
            (self.offline_address_book_id, ListKind::OfflineAddressBook),
            (self.room_list_id, ListKind::RoomList),
        ]
        .into_iter()
        .chain(address_lists)
        {
            if id <= 0 || required.insert(id, kind).is_some() {
                return Err(SegmentationError::InvalidPolicy);
            }
        }
        Ok(required)
    }
}

impl DirectoryObject {
    fn attribute(&self, attribute: Attribute) -> Option<&str> {
        match attribute {
            Attribute::Department => self.department.as_deref(),
            Attribute::Company => self.company.as_deref(),
            Attribute::Office => self.office.as_deref(),
            Attribute::City | Attribute::Title => None,
            Attribute::RecipientTypeDetails => Some(match self.object_kind {
                ObjectKind::Mailbox => "UserMailbox",
                ObjectKind::SharedMailbox => "SharedMailbox",
                ObjectKind::Room => "RoomMailbox",
                ObjectKind::Equipment => "EquipmentMailbox",
                ObjectKind::DistributionGroup => "MailUniversalDistributionGroup",
                ObjectKind::MailContact => "MailContact",
            }),
        }
    }
}

impl ListFilter {
    fn valid(&self) -> bool {
        valid_custom_attributes(&self.custom_attributes, MAX_LITERAL_BYTES)
            && self
                .country
                .as_deref()
                .is_none_or(|s| valid_text(s, MAX_LITERAL_BYTES))
    }

    fn matches(&self, object: &DirectoryObject) -> bool {
        fn literal(actual: Option<&String>, expected: &str) -> bool {
            actual.is_some_and(|value| {
                value.len() <= MAX_ATTRIBUTE_BYTES
                    && value.to_lowercase() == expected.to_lowercase()
            })
        }

        self.recipient_filter
            .as_ref()
            .is_none_or(|filter| filter.matches(|attr| object.attribute(attr)))
            && self
                .country
                .as_ref()
                .is_none_or(|expected| literal(object.country.as_ref(), expected))
            && self
                .custom_attributes
                .iter()
                .all(|(key, expected)| literal(object.custom_attributes.get(key), expected))
    }
}

impl AddressList {
    fn contains(&self, object: &DirectoryObject) -> bool {
        self.enabled
            && object.membership_list_ids.contains(&self.id)
            && (self.kind != ListKind::RoomList || object.object_kind == ObjectKind::Room)
            && self.filter.matches(object)
    }
}

/// A resolved assignment borrows the policy and only its referenced lists.
/// A failed resolution never produces a queryable segment.
pub struct AbpSegment<'a> {
    policy: &'a AddressBookPolicy,
    lists: BTreeMap<i64, &'a AddressList>,
}

impl<'a> AbpSegment<'a> {
    pub(super) fn policy(&self) -> &AddressBookPolicy {
        self.policy
    }

    /// Both tenant and assignment must come from authenticated server state.
    pub fn resolve(
        tenant_id: i64,
        assigned_policy_id: Option<i64>,
        policies: &'a [AddressBookPolicy],
        lists: &'a [AddressList],
    ) -> Result<Self, SegmentationError> {
        let id = assigned_policy_id.ok_or(SegmentationError::MissingAssignment)?;
        let mut matching = policies
            .iter()
            .filter(|p| p.tenant_id == tenant_id && p.id == id);
        let policy = matching.next().ok_or(SegmentationError::UnknownPolicy)?;
        if matching.next().is_some() {
            return Err(SegmentationError::DuplicatePolicy);
        }
        let required = policy.required_lists()?;
        let mut selected = BTreeMap::new();
        for list in lists.iter().filter(|list| list.tenant_id == tenant_id) {
            let Some(&kind) = required.get(&list.id) else {
                continue;
            };
            if list.kind != kind {
                return Err(SegmentationError::WrongListKind);
            }
            if selected.insert(list.id, list).is_some() {
                return Err(SegmentationError::DuplicateList);
            }
            if !list.filter.valid() {
                return Err(SegmentationError::InvalidFilter);
            }
        }
        if selected.len() != required.len() {
            return Err(SegmentationError::UnknownList);
        }
        Ok(Self {
            policy,
            lists: selected,
        })
    }

    /// A secondary list, even a stale OAB, cannot widen the current GAL.
    fn visible_in(&self, list_id: i64, object: &DirectoryObject) -> bool {
        let gal_id = self.policy.global_address_list_id;
        object.tenant_id == self.policy.tenant_id
            && !object.hidden_from_address_lists
            && object.id > 0
            && object.membership_list_ids.len() <= MAX_MEMBERSHIPS
            && object.membership_list_ids.first().is_some_and(|&id| id > 0)
            && valid_custom_attributes(&object.custom_attributes, MAX_ATTRIBUTE_BYTES)
            && self
                .lists
                .get(&gal_id)
                .is_some_and(|gal| gal.contains(object))
            && (list_id == gal_id
                || self
                    .lists
                    .get(&list_id)
                    .is_some_and(|list| list.contains(object)))
    }

    fn filter<'o>(&self, list_id: i64, objects: &'o [DirectoryObject]) -> Vec<&'o DirectoryObject> {
        objects
            .iter()
            .filter(|object| self.visible_in(list_id, object))
            .collect()
    }

    pub fn filter_gal<'o>(&self, objects: &'o [DirectoryObject]) -> Vec<&'o DirectoryObject> {
        self.filter(self.policy.global_address_list_id, objects)
    }

    pub fn filter_room_list<'o>(&self, objects: &'o [DirectoryObject]) -> Vec<&'o DirectoryObject> {
        self.filter(self.policy.room_list_id, objects)
    }

    pub fn filter_address_list<'o>(
        &self,
        list_id: i64,
        objects: &'o [DirectoryObject],
    ) -> Vec<&'o DirectoryObject> {
        if !self.policy.address_list_ids.contains(&list_id) {
            return Vec::new();
        }
        self.filter(list_id, objects)
    }

    /// Check each candidate against the trusted publication's tenant, ABP
    /// and OAB ID, including when multiple ABPs reference the same OAB.
    pub fn can_view_oab(&self, publication: Scope, oab_id: i64, object: &DirectoryObject) -> bool {
        publication.tenant_id == self.policy.tenant_id
            && publication.abp_id == self.policy.id
            && oab_id == self.policy.offline_address_book_id
            && self.visible_in(oab_id, object)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opath_filter::parse;
    use SegmentationError::*;

    const A: Scope = Scope {
        tenant_id: 1,
        abp_id: 10,
    };
    const B: Scope = Scope {
        tenant_id: 1,
        abp_id: 20,
    };

    fn policy(scope: Scope, gal: i64) -> AddressBookPolicy {
        AddressBookPolicy {
            id: scope.abp_id,
            tenant_id: scope.tenant_id,
            name: format!("ABP {}", scope.abp_id),
            global_address_list_id: gal,
            offline_address_book_id: gal + 1,
            room_list_id: gal + 2,
            address_list_ids: BTreeSet::from([gal + 3]),
        }
    }

    fn lists(gal: i64) -> [AddressList; 4] {
        [
            (gal, ListKind::GlobalAddressList),
            (gal + 1, ListKind::OfflineAddressBook),
            (gal + 2, ListKind::RoomList),
            (gal + 3, ListKind::AddressList),
        ]
        .map(|(id, kind)| AddressList {
            id,
            tenant_id: 1,
            kind,
            enabled: true,
            filter: ListFilter::default(),
        })
    }

    fn room(id: i64, memberships: &[i64]) -> DirectoryObject {
        DirectoryObject {
            id,
            tenant_id: 1,
            object_kind: ObjectKind::Room,
            hidden_from_address_lists: false,
            department: Some("Sales".into()),
            company: Some("Example".into()),
            office: Some("Paris-1".into()),
            country: Some("France".into()),
            custom_attributes: BTreeMap::new(),
            membership_list_ids: memberships.iter().copied().collect(),
        }
    }

    fn resolve<'a>(
        policies: &'a [AddressBookPolicy],
        lists: &'a [AddressList],
    ) -> Result<AbpSegment<'a>, SegmentationError> {
        AbpSegment::resolve(A.tenant_id, Some(A.abp_id), policies, lists)
    }

    fn visibility(segment: &AbpSegment<'_>, room: &DirectoryObject) -> [bool; 4] {
        let objects = std::slice::from_ref(room);
        [
            !segment.filter_gal(objects).is_empty(),
            segment.can_view_oab(A, 101, room),
            !segment.filter_room_list(objects).is_empty(),
            !segment.filter_address_list(103, objects).is_empty(),
        ]
    }

    #[test]
    fn both_segments_exclude_foreign_lists_and_stale_secondary_memberships() {
        let policies = [policy(A, 100), policy(B, 200)];
        let lists = [lists(100), lists(200)].concat();
        let objects = [
            room(1, &[100, 101, 102, 103, 201, 202, 203]),
            room(2, &[200, 201, 202, 203, 101, 102, 103]),
            room(3, &[101, 102, 103, 201, 202, 203]),
        ];
        for (scope, gal, foreign, other, expected) in
            [(A, 100, B, 200, &objects[0]), (B, 200, A, 100, &objects[1])]
        {
            let segment = AbpSegment::resolve(1, Some(scope.abp_id), &policies, &lists).unwrap();
            assert_eq!(segment.filter_gal(&objects), [expected]);
            assert_eq!(segment.filter_room_list(&objects), [expected]);
            assert_eq!(segment.filter_address_list(gal + 3, &objects), [expected]);
            for id in [gal, gal + 1, gal + 2, other + 3, 999] {
                assert!(segment.filter_address_list(id, &objects).is_empty());
            }
            for object in &objects {
                assert_eq!(
                    segment.can_view_oab(scope, gal + 1, object),
                    object == expected
                );
                assert!(!segment.can_view_oab(scope, other + 1, object));
                assert!(!segment.can_view_oab(foreign, gal + 1, object));
            }
        }
    }

    #[test]
    fn every_membership_combination_intersects_the_gal() {
        let policies = [policy(A, 100)];
        let lists = lists(100);
        let segment = resolve(&policies, &lists).unwrap();
        for bits in 0..16 {
            let mut object = room(1, &[]);
            for offset in 0..4 {
                if bits & (1 << offset) != 0 {
                    object.membership_list_ids.insert(100 + offset);
                }
            }
            let gal = bits & 1 != 0;
            assert_eq!(
                visibility(&segment, &object),
                [
                    gal,
                    gal && bits & 2 != 0,
                    gal && bits & 4 != 0,
                    gal && bits & 8 != 0,
                ]
            );
            object.hidden_from_address_lists = true;
            assert_eq!(visibility(&segment, &object), [false; 4]);
        }
        assert!(segment.filter_gal(&[]).is_empty());
    }

    #[test]
    fn only_rooms_appear_in_the_room_list() {
        let policies = [policy(A, 100)];
        let lists = lists(100);
        let segment = resolve(&policies, &lists).unwrap();
        let mut object = room(1, &[100, 101, 102, 103]);
        for kind in [
            ObjectKind::Mailbox,
            ObjectKind::SharedMailbox,
            ObjectKind::Room,
            ObjectKind::Equipment,
            ObjectKind::DistributionGroup,
            ObjectKind::MailContact,
        ] {
            object.object_kind = kind;
            assert_eq!(
                visibility(&segment, &object),
                [true, true, kind == ObjectKind::Room, true]
            );
        }
    }

    #[test]
    fn tenant_local_ids_do_not_authorize_foreign_objects_lists_or_publications() {
        let foreign = Scope { tenant_id: 2, ..A };
        let policies = [policy(foreign, 100), policy(A, 100)];
        let mut foreign_lists = lists(100);
        for list in &mut foreign_lists {
            list.tenant_id = 2;
            list.enabled = false;
        }
        assert_eq!(resolve(&policies, &foreign_lists).err(), Some(UnknownList));
        let lists = [foreign_lists, lists(100)].concat();
        let segment = resolve(&policies, &lists).unwrap();
        let mut object = room(1, &[100, 101, 102, 103]);
        assert_eq!(visibility(&segment, &object), [true; 4]);
        assert!(!segment.can_view_oab(foreign, 101, &object));
        object.tenant_id = 2;
        assert_eq!(visibility(&segment, &object), [false; 4]);
    }

    #[test]
    fn missing_dangling_foreign_and_ambiguous_assignments_never_resolve() {
        let policies = [policy(A, 100), policy(A, 200)];
        let lists = [lists(100), lists(200)].concat();
        for (tenant, assignment, error) in [
            (1, None, MissingAssignment),
            (1, Some(999), UnknownPolicy),
            (2, Some(A.abp_id), UnknownPolicy),
            (1, Some(A.abp_id), DuplicatePolicy),
        ] {
            assert_eq!(
                AbpSegment::resolve(tenant, assignment, &policies, &lists).err(),
                Some(error)
            );
        }
    }

    #[test]
    fn missing_duplicate_or_wrong_kind_lists_reject_resolution() {
        let policies = [policy(A, 100)];
        for index in 0..4 {
            let mut snapshot = lists(100).to_vec();
            let removed = snapshot.remove(index);
            assert_eq!(resolve(&policies, &snapshot).err(), Some(UnknownList));
            snapshot.push(removed.clone());
            snapshot.push(removed);
            assert_eq!(resolve(&policies, &snapshot).err(), Some(DuplicateList));
            let mut snapshot = lists(100);
            snapshot[index].kind = snapshot[(index + 1) % 4].kind;
            assert_eq!(resolve(&policies, &snapshot).err(), Some(WrongListKind));
        }
    }

    #[test]
    fn disabled_gal_blocks_all_views_and_other_disabled_lists_only_block_themselves() {
        let policies = [policy(A, 100)];
        let object = room(1, &[100, 101, 102, 103]);
        for index in 0..4 {
            let mut snapshot = lists(100);
            snapshot[index].enabled = false;
            let segment = resolve(&policies, &snapshot).unwrap();
            let mut expected = [index != 0; 4];
            expected[index] = false;
            assert_eq!(visibility(&segment, &object), expected);
        }
    }

    #[test]
    fn secondary_filters_apply_only_to_the_selected_list() {
        let mut policies = [policy(A, 100)];
        policies[0].address_list_ids.insert(104);
        let mut snapshot = lists(100).to_vec();
        snapshot.push(AddressList {
            id: 104,
            ..snapshot[3].clone()
        });
        for list in &mut snapshot[1..4] {
            list.filter.recipient_filter = Some(parse("-not Title -eq 'Manager'").unwrap());
        }
        let segment = resolve(&policies, &snapshot).unwrap();
        let objects = [room(1, &[100, 101, 102, 103, 104]), room(2, &[100, 103])];
        // Title is unavailable on this projection and stays unknown under NOT.
        assert_eq!(
            visibility(&segment, &objects[0]),
            [true, false, false, false]
        );
        assert_eq!(segment.filter_address_list(104, &objects), [&objects[0]]);
    }

    #[test]
    fn opath_and_literal_constraints_narrow_membership_without_fallback() {
        let policies = [policy(A, 100)];
        let mut lists = lists(100);
        lists[0].filter = ListFilter {
            recipient_filter: Some(
                parse(
                    "Department -eq 'sales' -and Company -eq 'Example' -and Office -like 'Paris*' \
                     -and RecipientTypeDetails -eq 'RoomMailbox'",
                )
                .unwrap(),
            ),
            country: Some("FRANCE".into()),
            custom_attributes: BTreeMap::from([(1, "North".into()), (15, "Café".into())]),
        };
        let segment = resolve(&policies, &lists).unwrap();
        let mut object = room(1, &[100, 101, 102, 103]);
        object.custom_attributes.insert(1, "north".into());
        assert_eq!(visibility(&segment, &object), [false; 4]);
        object.custom_attributes.insert(15, "CAFÉ".into());
        assert_eq!(visibility(&segment, &object), [true; 4]);
        let mut changed = object.clone();
        changed.custom_attributes.insert(15, "Caf*".into());
        assert_eq!(visibility(&segment, &changed), [false; 4]);
        changed = object.clone();
        changed.company = None;
        assert_eq!(visibility(&segment, &changed), [false; 4]);
        changed = object.clone();
        changed.country = Some("Canada".into());
        assert_eq!(visibility(&segment, &changed), [false; 4]);
        object.membership_list_ids.remove(&100);
        assert_eq!(visibility(&segment, &object), [false; 4]);
    }

    #[test]
    fn policy_ids_names_and_address_list_sets_are_bounded_and_distinct() {
        let base = policy(A, 100);
        for invalid in [
            AddressBookPolicy {
                tenant_id: 0,
                ..base.clone()
            },
            AddressBookPolicy {
                id: -1,
                ..base.clone()
            },
            AddressBookPolicy {
                name: " ".into(),
                ..base.clone()
            },
            AddressBookPolicy {
                name: "x".repeat(MAX_POLICY_NAME_BYTES + 1),
                ..base.clone()
            },
            AddressBookPolicy {
                room_list_id: 0,
                ..base.clone()
            },
            AddressBookPolicy {
                offline_address_book_id: 100,
                ..base.clone()
            },
        ] {
            assert_eq!(invalid.required_lists(), Err(InvalidPolicy));
        }
        let mut policy = base;
        for ids in [BTreeSet::new(), BTreeSet::from([0]), BTreeSet::from([102])] {
            policy.address_list_ids = ids;
            assert_eq!(policy.required_lists(), Err(InvalidPolicy));
        }
        policy.name = "x".repeat(MAX_POLICY_NAME_BYTES);
        policy.address_list_ids = (1000..).take(MAX_ADDRESS_LISTS).collect();
        assert!(policy.required_lists().is_ok());
        policy.address_list_ids.insert(999);
        assert_eq!(policy.required_lists(), Err(InvalidPolicy));
    }

    #[test]
    fn malformed_attributes_and_oversized_membership_sets_deny_visibility() {
        let policies = [policy(A, 100)];
        let snapshot = lists(100);
        let segment = resolve(&policies, &snapshot).unwrap();
        let mut object = room(1, &[100, 101, 102, 103]);
        for (key, value) in [
            (0, "x".into()),
            (16, "x".into()),
            (1, " ".into()),
            (15, "x".repeat(MAX_ATTRIBUTE_BYTES + 1)),
        ] {
            object.custom_attributes = BTreeMap::from([(key, value.clone())]);
            assert_eq!(visibility(&segment, &object), [false; 4]);
            let mut malformed = lists(100);
            malformed[3].filter.custom_attributes.insert(key, value);
            assert_eq!(resolve(&policies, &malformed).err(), Some(InvalidFilter));
        }
        object.custom_attributes = BTreeMap::from([(15, "x".repeat(MAX_ATTRIBUTE_BYTES))]);
        object.membership_list_ids = (1..).take(MAX_MEMBERSHIPS).collect();
        assert_eq!(visibility(&segment, &object), [true; 4]);
        object.membership_list_ids.insert(i64::MAX);
        assert_eq!(visibility(&segment, &object), [false; 4]);
        object.membership_list_ids = BTreeSet::from([0, 100, 101, 102, 103]);
        assert_eq!(visibility(&segment, &object), [false; 4]);
    }

    #[test]
    fn custom_attribute_literals_are_bounded_in_bytes_and_never_globs() {
        let policies = [policy(A, 100)];
        let mut snapshot = lists(100);
        let mut object = room(1, &[100, 101, 102, 103]);
        object.custom_attributes.insert(1, "Sales".into());
        let criteria = |value: String| BTreeMap::from([(1, value)]);
        snapshot[0].filter.custom_attributes = criteria("Sal*".into());
        assert_eq!(
            visibility(&resolve(&policies, &snapshot).unwrap(), &object),
            [false; 4]
        );
        let limit = "é".repeat(MAX_LITERAL_BYTES / 2);
        snapshot[0].filter.custom_attributes = criteria(limit.clone());
        object.custom_attributes = criteria(limit.clone());
        assert_eq!(
            visibility(&resolve(&policies, &snapshot).unwrap(), &object),
            [true; 4]
        );
        snapshot[0].filter.custom_attributes = criteria(format!("{limit}x"));
        assert_eq!(resolve(&policies, &snapshot).err(), Some(InvalidFilter));
    }
}
