//! RFC 6851 MOVE / UID MOVE admission and RFC 4315 COPYUID verification.
//! Keep one guard per authenticated folder pair and generation. Serialize
//! observations, admission, lookup and commit against the same locked state.
//! Discard the batch if that state changes. Publish replies only after commit.
#![forbid(unsafe_code)]

pub use crate::move_batch_cap_guard::MAX_TENANT_MESSAGES as MAX_TENANT_UIDS;
pub use crate::move_batch_guard::{UidRange, MAX_MOVE_UIDS, MAX_RANGES};
use crate::notify_event_guard::Folder;
use crate::qresync_modseq_fence::{validate_sequence_set, Error as SetError};
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Resolve both tenants and owners independently. Membership UIDs are
/// tag-local, so two distinct folders can share a backing mailbox.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub source: Folder,
    pub destination: Folder,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_uids: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_uids) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct UidValidity {
    pub source: u32,
    pub destination: u32,
}

/// Trusted evidence for this binding. Include protections on affected
/// source messages and effective grants after applying negative rights.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub revoked: bool,
    pub eligible: bool,
    pub source_read_only: bool,
    pub destination_read_only: bool,
    pub source_grant: Grant<'a>,
    pub destination_grant: Grant<'a>,
    pub validity: UidValidity,
    pub policy: Policy,
}

/// Internal categories only. Send a generic refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    InvalidTime,
    InvalidPolicy,
    InvalidUidValidity,
    InvalidUidSet,
    LimitExceeded,
    TenantLimit,
    Capacity,
    UnexpectedEffects,
}

/// Share one counter across all of a tenant's sessions. Charge holes too.
pub struct TenantBudget {
    tenant_id: i64,
    limit: usize,
    active: AtomicUsize,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, limit: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::AccessDenied);
        }
        if !(1..=MAX_TENANT_UIDS).contains(&limit) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            limit,
            active: AtomicUsize::new(0),
        })
    }

    fn reserve(&self, count: usize) -> Result<Reservation<'_>, Denial> {
        self.active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                active.checked_add(count).filter(|&n| n <= self.limit)
            })
            .map_err(|_| Denial::TenantLimit)?;
        Ok(Reservation {
            tenant: self,
            count,
        })
    }
}

struct Reservation<'a> {
    tenant: &'a TenantBudget,
    count: usize,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let _ = self
            .tenant
            .active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                active.checked_sub(self.count)
            });
    }
}

impl Binding {
    fn require_direct_user(
        self,
        user: &UserPrincipal,
        source: &MailboxPrincipal,
        destination: &MailboxPrincipal,
    ) -> Result<(), Denial> {
        if user.domain_id() != Some(self.source.tenant_id)
            || user.user().get() != self.source.key.user_id
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::AccessDenied);
        }
        for (mailbox, folder) in [(source, self.source), (destination, self.destination)] {
            if mailbox.actor() != user.user()
                || mailbox.mailbox().get() != folder.key.mailbox_id
                || mailbox.generation() != self.generation
                || mailbox.impersonator().is_some()
                || mailbox.agent_grant_id().is_some()
                || !mailbox.authority().can_mutate()
            {
                return Err(Denial::AccessDenied);
            }
        }
        Ok(())
    }
}

pub struct Guard<'t> {
    binding: Binding,
    tenant: &'t TenantBudget,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'t> Guard<'t> {
    pub fn new(
        tenant: &'t TenantBudget,
        binding: Binding,
        user: &UserPrincipal,
        source: &MailboxPrincipal,
        destination: &MailboxPrincipal,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        binding.require_direct_user(user, source, destination)?;
        Self::bind_verified(tenant, binding, ceiling)
    }

    fn bind_verified(
        tenant: &'t TenantBudget,
        binding: Binding,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        let src = binding.source;
        let dst = binding.destination;
        if binding.generation == Generation(0)
            || src.tenant_id != tenant.tenant_id
            || dst.tenant_id != tenant.tenant_id
            || src.key.user_id <= 0
            || src.key.user_id != dst.key.user_id
            || src.key.mailbox_id <= 0
            || dst.key.mailbox_id <= 0
            || src.key.tag_id <= 0
            || dst.key.tag_id <= 0
            || src == dst
        {
            return Err(Denial::AccessDenied);
        }
        ceiling.validate(MAX_MOVE_UIDS)?;
        Ok(Self {
            binding,
            tenant,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Deliver terminal evidence even without principals or a usable clock.
    /// A foreign event can neither install nor discover the first veto.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.legal_hold {
            Denial::LegalHold
        } else if live.immutable {
            Denial::Immutable
        } else if live.locked {
            Denial::Locked
        } else if live.revoked
            || matches!(live.source_grant, Grant::Revoked)
            || matches!(live.destination_grant, Grant::Revoked)
        {
            Denial::Revoked
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply inclusive UID spans after resolving sequence numbers and '*'.
    /// Preserve order, endpoints and duplicate spans. Check before fetching rows.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        source: &MailboxPrincipal,
        destination: &MailboxPrincipal,
        live: Live<'_>,
        requested: &[UidRange],
        now: i64,
    ) -> Result<Batch<'_>, Denial> {
        self.admit(live, requested, now, || {
            live.binding.require_direct_user(user, source, destination)
        })
    }

    fn admit(
        &mut self,
        live: Live<'_>,
        requested: &[UidRange],
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Batch<'_>, Denial> {
        self.observe(live)?;
        authorize()?;
        let (Grant::Active(src), Grant::Active(dst)) = (live.source_grant, live.destination_grant)
        else {
            return Err(Denial::Revoked);
        };
        if !live.eligible
            || live.source_read_only
            || live.destination_read_only
            || src.len() > 11
            || dst.len() > 11
            || !src.contains(&Permission::Read)
            || !src.contains(&Permission::SetDeleted)
            || !src.contains(&Permission::Expunge)
            || !dst.contains(&Permission::Insert)
        {
            return Err(Denial::AccessDenied);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(self.ceiling.max_uids)?;
        if live.validity.source == 0 || live.validity.destination == 0 {
            return Err(Denial::InvalidUidValidity);
        }
        // The shared validator checks strict order and sums inclusive
        // widths with checked arithmetic, without expanding any spans.
        let count = validate_sequence_set(requested).map_err(|error| match error {
            SetError::LimitExceeded => Denial::LimitExceeded,
            _ => Denial::InvalidUidSet,
        })?;
        if count > live.policy.max_uids {
            return Err(Denial::LimitExceeded);
        }
        let reservation = self.tenant.reserve(count)?;
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(requested.len())
            .map_err(|_| Denial::Capacity)?;
        ranges.extend_from_slice(requested);
        self.last_now = now;
        Ok(Batch {
            reservation,
            binding: self.binding,
            validity: live.validity,
            ranges,
            readable_destination: dst.contains(&Permission::Read),
        })
    }
}

#[must_use = "validate effects before commit and retain the reservation through settlement"]
pub struct Batch<'a> {
    reservation: Reservation<'a>,
    binding: Binding,
    validity: UidValidity,
    ranges: Vec<UidRange>,
    readable_destination: bool,
}

/// Actual transaction effects, in copy order. Include every source removal.
pub struct Effects<'a> {
    pub binding: Binding,
    pub validity: UidValidity,
    pub copied: &'a [u32],
    pub assigned: &'a [u32],
    pub expunged: &'a [u32],
}

/// Whether the committed MOVE may disclose its validated UID mapping.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyUid {
    Omit,
    Allowed,
}

impl Batch<'_> {
    /// The only spans to resolve in the locked source folder.
    pub fn ranges(&self) -> &[UidRange] {
        &self.ranges
    }

    /// Supply all live, non-deleted matches from the locked lookup. Missing
    /// UIDs are permitted. Roll back on any discrepancy. COPYUID disclosure
    /// also requires read access to the destination (RFC 4315 section 3).
    pub fn validate_effects(
        &self,
        matched: &[u32],
        effects: Effects<'_>,
    ) -> Result<CopyUid, Denial> {
        if effects.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if effects.validity != self.validity {
            return Err(Denial::InvalidUidValidity);
        }
        if matched.len() > self.reservation.count
            || effects.assigned.len() != matched.len()
            || effects.copied != matched
            || effects.expunged != matched
        {
            return Err(Denial::UnexpectedEffects);
        }
        let mut spans = self.ranges.iter().peekable();
        let (mut previous, mut allocated) = (0, 0);
        for (&uid, &assigned) in matched.iter().zip(effects.assigned) {
            while spans.peek().is_some_and(|span| span.last < uid) {
                spans.next();
            }
            if uid <= previous
                || assigned <= allocated
                || spans.peek().is_none_or(|span| uid < span.first)
            {
                return Err(Denial::UnexpectedEffects);
            }
            (previous, allocated) = (uid, assigned);
        }
        Ok(if self.readable_destination && !matched.is_empty() {
            CopyUid::Allowed
        } else {
            CopyUid::Omit
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use Denial::*;
    use Permission::{Expunge, Insert, Read, SetDeleted};

    const SOURCE: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const DESTINATION: Folder = Folder {
        key: FolderKey {
            mailbox_id: 5,
            tag_id: 6,
            ..SOURCE.key
        },
        ..SOURCE
    };
    const BINDING: Binding = Binding {
        source: SOURCE,
        destination: DESTINATION,
        generation: Generation(7),
    };
    const POLICY: Policy = Policy { max_uids: 4 };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        eligible: true,
        legal_hold: false,
        immutable: false,
        locked: false,
        revoked: false,
        source_read_only: false,
        destination_read_only: false,
        source_grant: Grant::Active(&[Read, SetDeleted, Expunge]),
        destination_grant: Grant::Active(&[Insert, Read]),
        validity: UidValidity {
            source: 8,
            destination: 9,
        },
        policy: POLICY,
    };
    const fn span(first: u32, last: u32) -> UidRange {
        UidRange { first, last }
    }
    const RANGES: &[UidRange] = &[span(1, 3), span(u32::MAX, u32::MAX)];

    fn guard(tenant: &TenantBudget) -> Guard<'_> {
        Guard::bind_verified(tenant, BINDING, POLICY).unwrap()
    }

    #[test]
    fn binds_both_tenants_owners_mailboxes_tags_and_generation() {
        assert_eq!(TenantBudget::new(0, 4).err(), Some(AccessDenied));
        let tenant = TenantBudget::new(1, 4).unwrap();
        for change in [
            |b: &mut Binding| b.generation = Generation(0),
            |b: &mut Binding| b.source.tenant_id = 2,
            |b: &mut Binding| b.destination.tenant_id = 2,
            |b: &mut Binding| b.source.key.user_id = 0,
            |b: &mut Binding| b.destination.key.user_id = 9,
            |b: &mut Binding| b.source.key.mailbox_id = -1,
            |b: &mut Binding| b.destination.key.mailbox_id = 0,
            |b: &mut Binding| b.source.key.tag_id = 0,
            |b: &mut Binding| b.destination.key.tag_id = 0,
            |b: &mut Binding| b.destination = b.source,
        ] {
            let mut binding = BINDING;
            change(&mut binding);
            assert_eq!(
                Guard::bind_verified(&tenant, binding, POLICY).err(),
                Some(AccessDenied)
            );
        }
        let mut same_store = BINDING;
        same_store.destination.key.mailbox_id = SOURCE.key.mailbox_id;
        assert!(Guard::bind_verified(&tenant, same_store, POLICY).is_ok());
    }

    #[test]
    fn only_matching_events_can_set_or_read_a_veto() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let mut guard = guard(&tenant);
        let held = Live {
            legal_hold: true,
            ..LIVE
        };
        for change in [
            |b: &mut Binding| b.generation = Generation(8),
            |b: &mut Binding| b.destination.tenant_id = 2,
            |b: &mut Binding| b.source.key.user_id = 3,
            |b: &mut Binding| b.source.key.mailbox_id = 9,
            |b: &mut Binding| b.destination.key.mailbox_id = 9,
            |b: &mut Binding| b.destination.key.tag_id = 10,
        ] {
            let mut foreign = held;
            change(&mut foreign.binding);
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
            assert_eq!(guard.observe(LIVE), Ok(()));
        }
        assert_eq!(guard.observe(held), Err(LegalHold));
        let mut foreign = LIVE;
        foreign.binding.destination.tenant_id = 2;
        assert_eq!(guard.observe(foreign), Err(AccessDenied));
        assert_eq!(guard.observe(LIVE), Err(LegalHold));
    }

    #[test]
    fn terminal_evidence_precedes_auth_time_policy_and_transient_state() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let revoked = Live {
            revoked: true,
            eligible: false,
            destination_read_only: true,
            policy: Policy { max_uids: 0 },
            ..LIVE
        };
        for (event, reason) in [
            (
                Live {
                    legal_hold: true,
                    immutable: true,
                    locked: true,
                    ..revoked
                },
                LegalHold,
            ),
            (
                Live {
                    immutable: true,
                    locked: true,
                    ..revoked
                },
                Immutable,
            ),
            (
                Live {
                    locked: true,
                    ..revoked
                },
                Locked,
            ),
            (revoked, Revoked),
            (
                Live {
                    source_grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Live {
                    destination_grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
        ] {
            let mut guard = guard(&tenant);
            assert_eq!(
                guard.admit(event, &[], -1, || unreachable!()).err(),
                Some(reason)
            );
            assert_eq!(
                guard.admit(LIVE, RANGES, i64::MAX, || unreachable!()).err(),
                Some(reason)
            );
            assert_eq!(guard.observe(LIVE), Err(reason));
            assert_eq!(guard.last_now, 0);
        }
    }

    #[test]
    fn transient_denials_do_not_advance_time_or_block_recovery() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let mut guard = guard(&tenant);
        assert_eq!(
            guard.admit(LIVE, RANGES, 5, || Err(AccessDenied)).err(),
            Some(AccessDenied)
        );
        for live in [
            Live {
                eligible: false,
                ..LIVE
            },
            Live {
                source_read_only: true,
                ..LIVE
            },
            Live {
                destination_read_only: true,
                ..LIVE
            },
            Live {
                source_grant: Grant::Active(&[SetDeleted, Expunge]),
                ..LIVE
            },
            Live {
                source_grant: Grant::Active(&[Read, Expunge]),
                ..LIVE
            },
            Live {
                source_grant: Grant::Active(&[Read, SetDeleted]),
                ..LIVE
            },
            Live {
                destination_grant: Grant::Active(&[Read]),
                ..LIVE
            },
            Live {
                destination_grant: Grant::Active(&[Insert; 12]),
                ..LIVE
            },
        ] {
            assert_eq!(
                guard.admit(live, RANGES, 5, || Ok(())).err(),
                Some(AccessDenied)
            );
        }
        assert!(guard.admit(LIVE, RANGES, 0, || Ok(())).is_ok());
    }

    #[test]
    fn ceilings_and_clock_are_checked_before_charging() {
        for limit in [0, MAX_TENANT_UIDS + 1] {
            assert_eq!(TenantBudget::new(1, limit).err(), Some(InvalidPolicy));
        }
        let tenant = TenantBudget::new(1, 4).unwrap();
        for max_uids in [0, MAX_MOVE_UIDS + 1] {
            assert_eq!(
                Guard::bind_verified(&tenant, BINDING, Policy { max_uids }).err(),
                Some(InvalidPolicy)
            );
        }
        let mut guard = guard(&tenant);
        assert!(guard.admit(LIVE, RANGES, 10, || Ok(())).is_ok());
        for max_uids in [0, 5, usize::MAX] {
            let live = Live {
                policy: Policy { max_uids },
                ..LIVE
            };
            assert_eq!(
                guard.admit(live, RANGES, 99, || Ok(())).err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.admit(LIVE, RANGES, now, || Ok(())).err(),
                Some(InvalidTime)
            );
        }
        assert_eq!(guard.last_now, 10);
        assert!(guard.admit(LIVE, RANGES, 10, || Ok(())).is_ok());
    }

    #[test]
    fn rejects_malformed_spans_before_reservation_and_charges_full_width() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let mut guard = guard(&tenant);
        for ranges in [
            &[][..],
            &[span(0, 1)],
            &[span(3, 1)],
            &[span(1, 1), span(1, 1)],
            &[span(2, 3), span(1, 1)],
            &[span(1, 2), span(2, 3)],
        ] {
            assert_eq!(
                guard.admit(LIVE, ranges, 4, || Ok(())).err(),
                Some(InvalidUidSet)
            );
        }
        let bomb = vec![span(1, 1); MAX_RANGES + 1];
        for ranges in [
            bomb.as_slice(),
            &[span(1, u32::MAX)],
            &[span(1, 2), span(4, 6)],
        ] {
            assert_eq!(
                guard.admit(LIVE, ranges, 4, || Ok(())).err(),
                Some(LimitExceeded)
            );
        }
        let lower = Live {
            policy: Policy { max_uids: 3 },
            ..LIVE
        };
        assert_eq!(
            guard.admit(lower, RANGES, 4, || Ok(())).err(),
            Some(LimitExceeded)
        );
        let batch = guard.admit(LIVE, RANGES, 0, || Ok(())).unwrap();
        assert_eq!(batch.ranges(), RANGES);
        assert_eq!(tenant.active.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn hard_ceiling_is_inclusive_across_disjoint_ranges() {
        let tenant = TenantBudget::new(1, MAX_MOVE_UIDS).unwrap();
        let policy = Policy {
            max_uids: MAX_MOVE_UIDS,
        };
        let mut guard = Guard::bind_verified(&tenant, BINDING, policy).unwrap();
        let live = Live { policy, ..LIVE };
        let max = u32::try_from(MAX_MOVE_UIDS).unwrap();
        let last = span(u32::MAX, u32::MAX);
        let over = [span(1, max), last];
        assert_eq!(
            guard.admit(live, &over, 1, || Ok(())).err(),
            Some(LimitExceeded)
        );
        let exact = [span(2, max), last];
        let batch = guard.admit(live, &exact, 0, || Ok(())).unwrap();
        assert_eq!(batch.ranges(), exact);
        assert_eq!(tenant.active.load(Ordering::Relaxed), MAX_MOVE_UIDS);
    }

    #[test]
    fn tenant_charge_is_shared_and_released_on_drop() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let mut first = guard(&tenant);
        let mut second = guard(&tenant);
        let batch = first.admit(LIVE, RANGES, 1, || Ok(())).unwrap();
        assert_eq!(
            second.admit(LIVE, RANGES, 2, || Ok(())).err(),
            Some(TenantLimit)
        );
        let other = TenantBudget::new(2, 4).unwrap();
        assert!(other.reserve(4).is_ok());
        drop(batch);
        assert!(second.admit(LIVE, RANGES, 1, || Ok(())).is_ok());
    }

    fn effects<'a>(matched: &'a [u32], assigned: &'a [u32]) -> Effects<'a> {
        Effects {
            binding: BINDING,
            validity: LIVE.validity,
            copied: matched,
            expunged: matched,
            assigned,
        }
    }

    #[test]
    fn validates_copyuid_mapping_and_exact_source_effects_with_holes() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let mut guard = guard(&tenant);
        let batch = guard.admit(LIVE, RANGES, 0, || Ok(())).unwrap();
        let matched = &[2, u32::MAX];
        let valid = || effects(matched, &[8, 10]);
        assert_eq!(
            batch.validate_effects(matched, valid()),
            Ok(CopyUid::Allowed)
        );
        assert_eq!(
            batch.validate_effects(&[], effects(&[], &[])),
            Ok(CopyUid::Omit)
        );
        for invalid in [
            Effects {
                copied: &[2],
                ..valid()
            },
            Effects {
                expunged: &[1, 2],
                ..valid()
            },
            effects(matched, &[8]),
            effects(matched, &[0, 8]),
            effects(matched, &[8, 8]),
            effects(matched, &[10, 8]),
        ] {
            assert_eq!(
                batch.validate_effects(matched, invalid),
                Err(UnexpectedEffects)
            );
        }
        for invalid in [&[0, 1], &[2, 2], &[3, 1], &[1, 4]] {
            assert_eq!(
                batch.validate_effects(invalid, effects(invalid, &[1, 2])),
                Err(UnexpectedEffects)
            );
        }
        let mut wrong = valid();
        wrong.binding.destination.tenant_id = 2;
        assert_eq!(batch.validate_effects(matched, wrong), Err(AccessDenied));
        let mut stale = valid();
        stale.validity.destination = 10;
        assert_eq!(
            batch.validate_effects(matched, stale),
            Err(InvalidUidValidity)
        );
    }

    #[test]
    fn invalid_epochs_fail_and_insert_only_destination_hides_copyuid() {
        let tenant = TenantBudget::new(1, 4).unwrap();
        let mut guard = guard(&tenant);
        for validity in [
            UidValidity {
                source: 0,
                destination: 9,
            },
            UidValidity {
                source: 8,
                destination: 0,
            },
        ] {
            let live = Live { validity, ..LIVE };
            assert_eq!(
                guard.admit(live, RANGES, 1, || Ok(())).err(),
                Some(InvalidUidValidity)
            );
        }
        let live = Live {
            destination_grant: Grant::Active(&[Insert]),
            ..LIVE
        };
        let batch = guard.admit(live, RANGES, 0, || Ok(())).unwrap();
        assert_eq!(
            batch.validate_effects(&[1], effects(&[1], &[7])),
            Ok(CopyUid::Omit)
        );
    }
}
