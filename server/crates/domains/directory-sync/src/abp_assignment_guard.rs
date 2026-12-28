//! EX13-18 Stage B (#1566). Resolve once per LDAP, NSPI, OAB or EAS operation.
//! Seed from one committed tenant revision. The host supplies fresh authenticated
//! identity, live directory generation and eligible rows under the same read fence.
//! Never use a cached binding as authority or retry a failed continuation unscoped.
#![forbid(unsafe_code)]

use crate::abp_segmentation::{AbpSegment, AddressBookPolicy, AddressList, SegmentationError};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashMap;

/// A trusted mailbox row. Keep the row when its assignment is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxAssignment {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub abp_id: Option<i64>,
    pub hidden_from_address_lists: bool,
    pub disabled: bool,
}

/// Cache key for a page, session or publication. All fields must still match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignmentSnapshot {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub abp_id: i64,
    pub gal_id: i64,
    pub room_list_id: i64,
    pub oab_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidTenant,
    DuplicateAssignment,
    MissingAssignment,
    MailboxUnavailable,
    Segmentation(SegmentationError),
    StaleGeneration,
    BindingMismatch,
    GenerationExhausted,
}

/// Only the key can outlive the operation. The segment borrows the guard so a
/// writer cannot invalidate it between list selection and recipient filtering.
pub struct ResolvedAssignment<'a> {
    snapshot: AssignmentSnapshot,
    segment: AbpSegment<'a>,
}

impl ResolvedAssignment<'_> {
    pub fn snapshot(&self) -> AssignmentSnapshot {
        self.snapshot
    }

    pub fn segment(&self) -> &AbpSegment<'_> {
        &self.segment
    }
}

/// One tenant, with a fixed mailbox inventory and policy catalog. Rebuild at a
/// new generation on catalog, membership or inventory changes. The caller owns
/// durable generation fencing across processes and restarts.
pub struct AbpAssignmentGuard<'a> {
    tenant_id: i64,
    generation: Option<Generation>,
    assignments: HashMap<ActorId, MailboxAssignment>,
    policies: &'a [AddressBookPolicy],
    lists: &'a [AddressList],
}

impl<'a> AbpAssignmentGuard<'a> {
    pub fn new(
        tenant_id: i64,
        generation: Generation,
        rows: &[MailboxAssignment],
        policies: &'a [AddressBookPolicy],
        lists: &'a [AddressList],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidTenant);
        }
        if generation == Generation(0) {
            return Err(Denial::StaleGeneration);
        }
        let mut assignments = HashMap::new();
        for &row in rows {
            if row.tenant_id != tenant_id {
                return Err(Denial::InvalidTenant);
            }
            if assignments.insert(row.user_id, row).is_some() {
                return Err(Denial::DuplicateAssignment);
            }
        }
        Ok(Self {
            tenant_id,
            generation: Some(generation),
            assignments,
            policies,
            lists,
        })
    }

    fn check_revision(&self, tenant_id: i64, generation: Generation) -> Result<(), Denial> {
        if self.tenant_id != tenant_id {
            return Err(Denial::InvalidTenant);
        }
        if self.generation.ok_or(Denial::GenerationExhausted)? != generation {
            return Err(Denial::StaleGeneration);
        }
        Ok(())
    }

    /// Pass the previous snapshot for every continuation or cached result.
    /// Even an exact match requires a fresh resolution of the current policy.
    pub fn resolve(
        &self,
        tenant_id: i64,
        user_id: ActorId,
        live_generation: Generation,
        previous: Option<AssignmentSnapshot>,
    ) -> Result<ResolvedAssignment<'_>, Denial> {
        self.check_revision(tenant_id, live_generation)?;
        if previous.is_some_and(|key| key.generation != live_generation) {
            return Err(Denial::StaleGeneration);
        }
        let row = self
            .assignments
            .get(&user_id)
            .ok_or(Denial::MissingAssignment)?;
        if row.disabled || row.hidden_from_address_lists {
            return Err(Denial::MailboxUnavailable);
        }
        let abp_id = row.abp_id.ok_or(Denial::MissingAssignment)?;
        let segment = AbpSegment::resolve(tenant_id, Some(abp_id), self.policies, self.lists)
            .map_err(Denial::Segmentation)?;
        let policy = segment.policy();
        let snapshot = AssignmentSnapshot {
            tenant_id,
            user_id,
            abp_id: policy.id,
            gal_id: policy.global_address_list_id,
            room_list_id: policy.room_list_id,
            oab_id: policy.offline_address_book_id,
            generation: live_generation,
        };
        if previous.is_some_and(|key| key != snapshot) {
            return Err(Denial::BindingMismatch);
        }
        Ok(ResolvedAssignment { snapshot, segment })
    }

    /// Apply a trusted replacement under the tenant write fence. Any change,
    /// including restoration, invalidates all viewers once. Even a dangling new
    /// policy must displace the old one. Exhaustion permanently closes the guard.
    pub fn update(
        &mut self,
        expected: Generation,
        replacement: MailboxAssignment,
    ) -> Result<Generation, Denial> {
        self.check_revision(replacement.tenant_id, expected)?;
        let row = self
            .assignments
            .get_mut(&replacement.user_id)
            .ok_or(Denial::MissingAssignment)?;
        if *row == replacement {
            return Ok(expected);
        }
        self.generation = expected.0.checked_add(1).map(Generation);
        let next = self.generation.ok_or(Denial::GenerationExhausted)?;
        *row = replacement;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abp_segmentation::{DirectoryObject, ListKind, ObjectKind};
    use setjoin_http_wire::oab_binpatch::Scope;

    const INITIAL: Generation = Generation(7);

    fn mailbox(id: i64) -> MailboxAssignment {
        MailboxAssignment {
            tenant_id: 1,
            user_id: ActorId::new(id).unwrap(),
            abp_id: Some(10),
            hidden_from_address_lists: false,
            disabled: false,
        }
    }

    fn policies() -> [AddressBookPolicy; 2] {
        // The same books can serve distinct ABPs. Their keys must still differ.
        [10, 20].map(|id| AddressBookPolicy {
            id,
            tenant_id: 1,
            name: format!("Policy {id}"),
            global_address_list_id: 100,
            room_list_id: 101,
            offline_address_book_id: 102,
            address_list_ids: [103].into(),
        })
    }

    fn lists() -> [AddressList; 4] {
        [
            (100, ListKind::GlobalAddressList),
            (101, ListKind::RoomList),
            (102, ListKind::OfflineAddressBook),
            (103, ListKind::AddressList),
        ]
        .map(|(id, kind)| AddressList {
            id,
            tenant_id: 1,
            kind,
            enabled: true,
            filter: Default::default(),
        })
    }

    #[test]
    fn snapshot_and_recipient_decisions_use_the_same_policy() {
        let viewer = mailbox(8);
        let policies = policies();
        let lists = lists();
        let guard = AbpAssignmentGuard::new(1, INITIAL, &[viewer], &policies, &lists).unwrap();
        let resolved = guard.resolve(1, viewer.user_id, INITIAL, None).unwrap();
        let key = resolved.snapshot();
        assert_eq!(
            key,
            AssignmentSnapshot {
                tenant_id: 1,
                user_id: viewer.user_id,
                abp_id: 10,
                gal_id: 100,
                room_list_id: 101,
                oab_id: 102,
                generation: INITIAL,
            }
        );
        let rooms = [DirectoryObject {
            id: 77,
            tenant_id: 1,
            object_kind: ObjectKind::Room,
            hidden_from_address_lists: false,
            department: None,
            company: None,
            office: None,
            country: None,
            custom_attributes: Default::default(),
            membership_list_ids: [100, 101, 102].into(),
        }];
        let segment = resolved.segment();
        assert_eq!(segment.filter_gal(&rooms), [&rooms[0]]);
        assert_eq!(segment.filter_room_list(&rooms), [&rooms[0]]);
        for abp_id in [10, 20] {
            let scope = Scope {
                tenant_id: 1,
                abp_id,
            };
            assert_eq!(
                segment.can_view_oab(scope, key.oab_id, &rooms[0]),
                abp_id == 10
            );
        }
    }

    #[test]
    fn continuation_checks_every_field_and_the_independent_live_revision() {
        let rows = [mailbox(8), mailbox(9)];
        let user = rows[0].user_id;
        let policies = policies();
        let lists = lists();
        let guard = AbpAssignmentGuard::new(1, INITIAL, &rows, &policies, &lists).unwrap();
        let key = guard.resolve(1, user, INITIAL, None).unwrap().snapshot();
        assert!(guard.resolve(1, user, INITIAL, Some(key)).is_ok());
        for changed in [
            AssignmentSnapshot {
                tenant_id: 2,
                ..key
            },
            AssignmentSnapshot {
                user_id: rows[1].user_id,
                ..key
            },
            AssignmentSnapshot { abp_id: 20, ..key },
            AssignmentSnapshot { gal_id: 200, ..key },
            AssignmentSnapshot {
                room_list_id: 201,
                ..key
            },
            AssignmentSnapshot { oab_id: 202, ..key },
        ] {
            assert_eq!(
                guard.resolve(1, user, INITIAL, Some(changed)).err(),
                Some(Denial::BindingMismatch)
            );
        }
        for generation in [Generation(0), Generation(6), Generation(8)] {
            let changed = AssignmentSnapshot { generation, ..key };
            assert_eq!(
                guard.resolve(1, user, INITIAL, Some(changed)).err(),
                Some(Denial::StaleGeneration)
            );
            assert_eq!(
                guard.resolve(1, user, generation, None).err(),
                Some(Denial::StaleGeneration)
            );
        }
    }

    #[test]
    fn missing_duplicate_and_foreign_assignments_cannot_supply_a_view() {
        let row = mailbox(8);
        let foreign = MailboxAssignment {
            tenant_id: 2,
            ..row
        };
        let unassigned = MailboxAssignment {
            abp_id: None,
            ..row
        };
        let policies = policies();
        let lists = lists();
        let seed = |rows: &[MailboxAssignment]| {
            AbpAssignmentGuard::new(1, INITIAL, rows, &policies, &lists)
        };
        for duplicate in [row, unassigned] {
            assert_eq!(
                seed(&[row, duplicate]).err(),
                Some(Denial::DuplicateAssignment)
            );
        }
        assert_eq!(seed(&[foreign]).err(), Some(Denial::InvalidTenant));
        let guard = seed(&[unassigned]).unwrap();
        for user in [row.user_id, mailbox(9).user_id] {
            assert_eq!(
                guard.resolve(1, user, INITIAL, None).err(),
                Some(Denial::MissingAssignment)
            );
        }
        assert_eq!(
            guard.resolve(2, row.user_id, INITIAL, None).err(),
            Some(Denial::InvalidTenant)
        );
    }

    #[test]
    fn ambiguous_policy_and_foreign_list_references_fail_before_binding() {
        let row = mailbox(8);
        let failure = |policies: &[AddressBookPolicy], lists: &[AddressList]| {
            let guard = AbpAssignmentGuard::new(1, INITIAL, &[row], policies, lists).unwrap();
            guard.resolve(1, row.user_id, INITIAL, None).err()
        };
        let mut duplicate = policies();
        duplicate[1].id = 10;
        assert_eq!(
            failure(&duplicate, &lists()),
            Some(Denial::Segmentation(SegmentationError::DuplicatePolicy))
        );
        for index in 0..4 {
            let mut catalog = lists();
            catalog[index].tenant_id = 2;
            assert_eq!(
                failure(&policies(), &catalog),
                Some(Denial::Segmentation(SegmentationError::UnknownList))
            );
        }
    }

    #[test]
    fn reassignment_removal_and_restoration_never_reuse_a_binding() {
        let mut row = mailbox(8);
        let policies = policies();
        let lists = lists();
        let mut guard = AbpAssignmentGuard::new(1, INITIAL, &[row], &policies, &lists).unwrap();
        let key = guard
            .resolve(1, row.user_id, INITIAL, None)
            .unwrap()
            .snapshot();
        let mut current = INITIAL;
        for (abp_id, next) in [(Some(20), 8), (None, 9), (Some(99), 10), (Some(10), 11)] {
            row.abp_id = abp_id;
            current = guard.update(current, row).unwrap();
            assert_eq!(current, Generation(next));
            assert_eq!(guard.update(current, row), Ok(current));
            assert_eq!(
                guard.resolve(1, row.user_id, current, Some(key)).err(),
                Some(Denial::StaleGeneration)
            );
            let result = guard.resolve(1, row.user_id, current, None);
            match abp_id {
                None => assert_eq!(result.err(), Some(Denial::MissingAssignment)),
                Some(99) => assert_eq!(
                    result.err(),
                    Some(Denial::Segmentation(SegmentationError::UnknownPolicy))
                ),
                Some(id) => assert_eq!(result.unwrap().snapshot().abp_id, id),
            }
        }
    }

    #[test]
    fn visibility_changes_invalidate_other_viewers_and_combined_changes_bump_once() {
        let viewer = mailbox(8);
        let target = mailbox(9);
        let policies = policies();
        let lists = lists();
        for (hidden, disabled) in [(true, false), (false, true), (true, true)] {
            let mut guard =
                AbpAssignmentGuard::new(1, INITIAL, &[viewer, target], &policies, &lists).unwrap();
            let key = guard
                .resolve(1, viewer.user_id, INITIAL, None)
                .unwrap()
                .snapshot();
            let changed = MailboxAssignment {
                hidden_from_address_lists: hidden,
                disabled,
                ..target
            };
            let next = guard.update(INITIAL, changed).unwrap();
            assert_eq!(next, Generation(8));
            assert_eq!(guard.update(next, changed), Ok(next));
            assert_eq!(guard.update(INITIAL, target), Err(Denial::StaleGeneration));
            assert_eq!(
                guard.resolve(1, target.user_id, next, None).err(),
                Some(Denial::MailboxUnavailable)
            );
            assert_eq!(
                guard.resolve(1, viewer.user_id, next, Some(key)).err(),
                Some(Denial::StaleGeneration)
            );
            assert!(guard.resolve(1, viewer.user_id, next, None).is_ok());
            assert_eq!(guard.update(next, target), Ok(Generation(9)));
            assert!(guard
                .resolve(1, target.user_id, Generation(9), None)
                .is_ok());
        }
    }

    #[test]
    fn bad_writes_leave_revision_intact_but_overflow_fences_all_reads_and_writes() {
        let row = mailbox(8);
        let max = Generation(u64::MAX);
        let policies = policies();
        let lists = lists();
        let seed = |generation| AbpAssignmentGuard::new(1, generation, &[row], &policies, &lists);
        assert_eq!(seed(Generation(0)).err(), Some(Denial::StaleGeneration));
        let mut guard = seed(max).unwrap();
        let foreign = MailboxAssignment {
            tenant_id: 2,
            ..row
        };
        assert_eq!(guard.update(max, foreign), Err(Denial::InvalidTenant));
        assert_eq!(
            guard.update(max, mailbox(9)),
            Err(Denial::MissingAssignment)
        );
        assert_eq!(guard.update(max, row), Ok(max));
        let revoked = MailboxAssignment {
            disabled: true,
            ..row
        };
        assert_eq!(guard.update(max, revoked), Err(Denial::GenerationExhausted));
        assert_eq!(guard.update(max, row), Err(Denial::GenerationExhausted));
        assert_eq!(
            guard.resolve(1, row.user_id, max, None).err(),
            Some(Denial::GenerationExhausted)
        );
    }
}
