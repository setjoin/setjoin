//! Address book segmentation for one trusted directory snapshot. Supply the
//! authenticated viewer's recipient ID and materialized list memberships.
//! Apply this filter before search, counts, pagination or offline export.
//! It grants no mail delivery or directory access rights of its own.

use std::collections::{BTreeMap, BTreeSet};

/// All four kinds share a list ID namespace. OAB members are candidates for
/// export and must still pass the current GAL and assignment checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    GlobalAddressList,
    OfflineAddressBook,
    RoomList,
    AddressList,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressList {
    pub id: i64,
    pub kind: ListKind,
    pub member_ids: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressBookPolicy {
    pub id: i64,
    pub gal_id: i64,
    pub oab_id: i64,
    pub room_list_id: i64,
    pub address_list_ids: Vec<i64>,
}

/// One row per canonical recipient, including rooms. Never infer assignment
/// from a domain, alias or membership in a possibly overlapping list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recipient {
    pub id: i64,
    pub policy_id: Option<i64>,
    pub is_room: bool,
    pub hidden: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    InvalidId,
    DuplicatePolicy,
    DuplicateList,
    DuplicateRecipient,
    DuplicateMember,
    DuplicateListReference,
    MissingAddressLists,
    UnknownPolicy,
    UnknownList,
    UnknownRecipient,
    WrongListKind,
}

struct IndexedList {
    kind: ListKind,
    members: BTreeSet<i64>,
}

/// The indexes are private so an invalid or partially loaded snapshot cannot
/// be queried. Policy, list and recipient IDs are independently unique.
pub struct AddressBook<'a> {
    policies: BTreeMap<i64, &'a AddressBookPolicy>,
    lists: BTreeMap<i64, IndexedList>,
    recipients: BTreeMap<i64, Recipient>,
}

impl<'a> AddressBook<'a> {
    pub fn new(
        policies: &'a [AddressBookPolicy],
        lists: &[AddressList],
        recipients: &[Recipient],
    ) -> Result<Self, ValidationError> {
        let mut book = Self {
            policies: BTreeMap::new(),
            lists: BTreeMap::new(),
            recipients: BTreeMap::new(),
        };
        for policy in policies {
            if policy.id <= 0 {
                return Err(ValidationError::InvalidId);
            }
            if book.policies.insert(policy.id, policy).is_some() {
                return Err(ValidationError::DuplicatePolicy);
            }
        }
        for recipient in recipients {
            if recipient.id <= 0 {
                return Err(ValidationError::InvalidId);
            }
            if book.recipients.insert(recipient.id, *recipient).is_some() {
                return Err(ValidationError::DuplicateRecipient);
            }
            if let Some(id) = recipient.policy_id {
                if !book.policies.contains_key(&id) {
                    return Err(ValidationError::UnknownPolicy);
                }
            }
        }
        for list in lists {
            if list.id <= 0 {
                return Err(ValidationError::InvalidId);
            }
            let mut members = BTreeSet::new();
            for &id in &list.member_ids {
                if !book.recipients.contains_key(&id) {
                    return Err(ValidationError::UnknownRecipient);
                }
                if !members.insert(id) {
                    return Err(ValidationError::DuplicateMember);
                }
            }
            let indexed = IndexedList {
                kind: list.kind,
                members,
            };
            if book.lists.insert(list.id, indexed).is_some() {
                return Err(ValidationError::DuplicateList);
            }
        }
        for policy in policies {
            book.validate_policy(policy)?;
        }
        Ok(book)
    }

    fn validate_policy(&self, policy: &AddressBookPolicy) -> Result<(), ValidationError> {
        if policy.address_list_ids.is_empty() {
            return Err(ValidationError::MissingAddressLists);
        }
        let mut seen = BTreeSet::new();
        let mut require = |id, kind| {
            if !seen.insert(id) {
                return Err(ValidationError::DuplicateListReference);
            }
            let list = self.lists.get(&id).ok_or(ValidationError::UnknownList)?;
            if list.kind != kind {
                return Err(ValidationError::WrongListKind);
            }
            Ok(())
        };
        require(policy.gal_id, ListKind::GlobalAddressList)?;
        require(policy.oab_id, ListKind::OfflineAddressBook)?;
        require(policy.room_list_id, ListKind::RoomList)?;
        for &id in &policy.address_list_ids {
            require(id, ListKind::AddressList)?;
        }
        Ok(())
    }

    /// An assigned viewer must also belong to the assigned GAL. No default
    /// policy or organization-wide fallback exists in this evaluator.
    pub fn policy_for(&self, viewer_id: i64) -> Option<&AddressBookPolicy> {
        let policy_id = self.recipients.get(&viewer_id)?.policy_id?;
        let policy = self.policies.get(&policy_id)?;
        let gal = self.lists.get(&policy.gal_id)?;
        gal.members.contains(&viewer_id).then_some(*policy)
    }

    fn gal_recipient(&self, policy: &AddressBookPolicy, target_id: i64) -> Option<&Recipient> {
        let target = self.recipients.get(&target_id)?;
        let gal = self.lists.get(&policy.gal_id)?;
        (!target.hidden && target.policy_id == Some(policy.id) && gal.members.contains(&target_id))
            .then_some(target)
    }

    /// Direct lookup has the same boundary as browsing the viewer's GAL.
    pub fn can_discover(&self, viewer_id: i64, target_id: i64) -> bool {
        self.policy_for(viewer_id)
            .and_then(|policy| self.gal_recipient(policy, target_id))
            .is_some()
    }

    /// Return ascending recipient IDs. Unknown and out-of-policy lists are
    /// indistinguishable from empty lists, even if they contain visible people.
    pub fn visible_recipients(&self, viewer_id: i64, list_id: i64) -> Vec<i64> {
        let Some(policy) = self.policy_for(viewer_id) else {
            return Vec::new();
        };
        let Some(list) = self.lists.get(&list_id) else {
            return Vec::new();
        };
        let assigned = match list.kind {
            ListKind::GlobalAddressList => policy.gal_id == list_id,
            ListKind::OfflineAddressBook => policy.oab_id == list_id,
            ListKind::RoomList => policy.room_list_id == list_id,
            ListKind::AddressList => policy.address_list_ids.contains(&list_id),
        };
        if !assigned {
            return Vec::new();
        }
        list.members
            .iter()
            .filter_map(|&id| self.gal_recipient(policy, id))
            .filter(|target| list.kind != ListKind::RoomList || target.is_room)
            .map(|target| target.id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ListKind::{GlobalAddressList, OfflineAddressBook, RoomList};
    use ValidationError::*;

    fn list(id: i64, kind: ListKind, members: &[i64]) -> AddressList {
        AddressList {
            id,
            kind,
            member_ids: members.to_vec(),
        }
    }

    fn recipient(id: i64, policy_id: Option<i64>) -> Recipient {
        Recipient {
            id,
            policy_id,
            is_room: false,
            hidden: false,
        }
    }

    struct Snapshot {
        policies: Vec<AddressBookPolicy>,
        lists: Vec<AddressList>,
        recipients: Vec<Recipient>,
    }

    impl Snapshot {
        fn book(&self) -> Result<AddressBook<'_>, ValidationError> {
            AddressBook::new(&self.policies, &self.lists, &self.recipients)
        }
    }

    fn snapshot() -> Snapshot {
        // Both policies intentionally share all four kinds of list. The OAB,
        // room list and address list include room 7, absent from the GAL.
        let policy = AddressBookPolicy {
            id: 10,
            gal_id: 100,
            oab_id: 101,
            room_list_id: 102,
            address_list_ids: vec![103, 104],
        };
        let mut other = policy.clone();
        other.id = 20;
        other.address_list_ids = vec![103, 105];
        let mut recipients = vec![
            recipient(1, Some(10)),
            recipient(2, Some(10)),
            recipient(3, Some(10)),
            recipient(4, Some(20)),
            recipient(5, None),
            recipient(6, Some(10)),
            recipient(7, Some(10)),
        ];
        for target in &mut recipients {
            target.is_room = matches!(target.id, 3..=7);
            target.hidden = target.id == 6;
        }
        Snapshot {
            policies: vec![policy, other],
            lists: vec![
                list(100, GlobalAddressList, &[6, 5, 4, 3, 2, 1]),
                list(101, OfflineAddressBook, &[7, 6, 5, 4, 3, 2]),
                list(102, RoomList, &[7, 6, 5, 4, 3, 2, 1]),
                list(103, ListKind::AddressList, &[7, 6, 5, 4, 2]),
                list(104, ListKind::AddressList, &[1, 3]),
                list(105, ListKind::AddressList, &[1, 4]),
            ],
            recipients,
        }
    }

    #[test]
    fn overlapping_lists_never_expand_the_assigned_segment() {
        let data = snapshot();
        let book = data.book().unwrap();
        assert_eq!(book.policy_for(1), Some(&data.policies[0]));
        assert_eq!(book.visible_recipients(1, 100), [1, 2, 3]);
        assert_eq!(book.visible_recipients(1, 101), [2, 3]);
        assert_eq!(book.visible_recipients(1, 102), [3]);
        assert_eq!(book.visible_recipients(1, 103), [2]);
        assert_eq!(book.visible_recipients(1, 104), [1, 3]);
        assert!(book.visible_recipients(1, 105).is_empty());
        assert!(book.visible_recipients(1, 999).is_empty());
        for id in [100, 101, 102, 103, 105] {
            assert_eq!(book.visible_recipients(4, id), [4]);
        }
    }

    #[test]
    fn direct_lookup_matches_gal_in_both_directions() {
        let data = snapshot();
        let book = data.book().unwrap();
        assert!(book.can_discover(1, 2));
        assert!(!book.can_discover(1, 4));
        assert!(!book.can_discover(4, 1));
        for viewer in 1..=8 {
            let gal = book.visible_recipients(viewer, 100);
            for target in 1..=8 {
                assert_eq!(book.can_discover(viewer, target), gal.contains(&target));
            }
        }
    }

    #[test]
    fn unassigned_unknown_and_out_of_gal_viewers_have_no_fallback() {
        let data = snapshot();
        let book = data.book().unwrap();
        for viewer in [5, 7, 999] {
            assert_eq!(book.policy_for(viewer), None);
            assert!(!book.can_discover(viewer, viewer));
            assert!(!book.can_discover(viewer, 1));
            assert!(!book.can_discover(1, viewer));
            for list in &data.lists {
                assert!(book.visible_recipients(viewer, list.id).is_empty());
            }
        }
    }

    #[test]
    fn foreign_lists_cannot_be_selected_even_when_members_match() {
        let mut data = snapshot();
        data.lists.extend([
            list(200, GlobalAddressList, &[1, 4]),
            list(201, OfflineAddressBook, &[1, 4]),
            list(202, RoomList, &[3, 4]),
        ]);
        let other = &mut data.policies[1];
        other.gal_id = 200;
        other.oab_id = 201;
        other.room_list_id = 202;
        let book = data.book().unwrap();
        for id in [200, 201, 202, 105] {
            assert!(book.visible_recipients(1, id).is_empty());
            assert_eq!(book.visible_recipients(4, id), [4]);
        }
    }

    #[test]
    fn repeated_or_conflicting_assignments_in_either_order_are_invalid() {
        for assignment in [None, Some(10), Some(20)] {
            let mut data = snapshot();
            data.recipients.push(recipient(1, assignment));
            assert_eq!(data.book().err(), Some(DuplicateRecipient));
            data.recipients.reverse();
            assert_eq!(data.book().err(), Some(DuplicateRecipient));
        }
    }

    #[test]
    fn duplicate_definitions_members_and_references_are_invalid() {
        let mut data = snapshot();
        data.policies[1].id = 10;
        assert_eq!(data.book().err(), Some(DuplicatePolicy));
        let mut data = snapshot();
        data.lists[1].id = 100;
        assert_eq!(data.book().err(), Some(DuplicateList));
        let mut data = snapshot();
        data.lists[0].member_ids.push(1);
        assert_eq!(data.book().err(), Some(DuplicateMember));
        for id in [100, 101, 102, 103] {
            let mut data = snapshot();
            data.policies[0].address_list_ids.push(id);
            assert_eq!(data.book().err(), Some(DuplicateListReference));
        }
    }

    #[test]
    fn incomplete_or_mistyped_components_reject_the_snapshot() {
        for index in 0..4 {
            let mut data = snapshot();
            data.lists.remove(index);
            assert_eq!(data.book().err(), Some(UnknownList));
            let mut data = snapshot();
            data.lists[index].kind = data.lists[(index + 1) % 4].kind;
            assert_eq!(data.book().err(), Some(WrongListKind));
        }
        let mut data = snapshot();
        data.policies[0].address_list_ids.clear();
        assert_eq!(data.book().err(), Some(MissingAddressLists));
    }

    #[test]
    fn dangling_assignments_and_members_reject_the_snapshot() {
        let mut data = snapshot();
        data.recipients[0].policy_id = Some(999);
        assert_eq!(data.book().err(), Some(UnknownPolicy));
        let mut data = snapshot();
        data.lists[0].member_ids.push(999);
        assert_eq!(data.book().err(), Some(UnknownRecipient));
    }

    #[test]
    fn nonpositive_ids_are_invalid_in_each_namespace() {
        for id in [-1, 0] {
            let mut data = snapshot();
            data.policies[0].id = id;
            assert_eq!(data.book().err(), Some(InvalidId));
            let mut data = snapshot();
            data.lists[0].id = id;
            assert_eq!(data.book().err(), Some(InvalidId));
            let mut data = snapshot();
            data.recipients[0].id = id;
            assert_eq!(data.book().err(), Some(InvalidId));
        }
    }
}
