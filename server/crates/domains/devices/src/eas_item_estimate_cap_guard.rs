//! GetItemEstimate admission for one provisioned owner mailbox. Serialize
//! estimates with Sync commits and device events. Restore committed cursors
//! and replay terminal events before serving requests after a restart.
//! An estimate may repeat the current SyncKey but never issues or spends one.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    eas_activesync_air_filter::FilterType,
    eas_folder_sync::MAX_FOLDERS,
    eas_sync::{RemoteWipe, SyncKey},
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{HashMap, HashSet};

// Same raw batch ceiling as Ping. Apply it during decoding as well.
pub const MAX_COLLECTIONS: usize = 100;
const MAX_ID_BYTES: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_collections: usize,
    /// All explicitly allows an unlimited lookback. Finite limits exclude All.
    pub max_filter: FilterType,
}

/// Refresh both sealed principals on every attempt.
pub struct Access {
    domain_id: Option<i64>,
    actor: ActorId,
    mailbox_id: MailboxId,
    generation: Generation,
    direct_owner: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            mailbox_id: mailbox.mailbox(),
            generation: user.generation(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.mailbox_id != binding.mailbox_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Decoded request. The digest covers the presented SyncKey as a big-endian u64.
#[derive(Clone, Copy)]
pub struct Collection<'a> {
    pub collection_id: &'a str,
    pub sync_key_sha256: [u8; 32],
    pub filter_type: u32,
}

impl<'a> Collection<'a> {
    pub fn new(collection_id: &'a str, presented: SyncKey, filter_type: u32) -> Self {
        Self {
            collection_id,
            sync_key_sha256: Sha256::digest(presented.0.to_be_bytes()).into(),
            filter_type,
        }
    }

    fn check(&self, current: SyncKey, max_filter: FilterType) -> Result<(), Denial> {
        let filter =
            FilterType::try_from(self.filter_type).map_err(|_| Denial::InvalidFilterType)?;
        if max_filter != FilterType::All
            && (filter == FilterType::All || filter as u8 > max_filter as u8)
        {
            return Err(Denial::InvalidFilterType);
        }
        let presented = CtOutput::<Sha256>::new(self.sync_key_sha256.into());
        let expected = CtOutput::<Sha256>::new(Sha256::digest(current.0.to_be_bytes()));
        if current.0 == 0 || presented == CtOutput::new([0; 32].into()) || presented != expected {
            return Err(Denial::InvalidSyncKey);
        }
        Ok(())
    }
}

/// Fresh authorized server evidence in request order. Only server IDs are
/// retained. A collection must already have completed its initial Sync.
#[derive(Clone, Copy)]
pub struct Cursor<'a> {
    pub binding: Binding,
    pub collection_id: &'a str,
    pub current: SyncKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    EmptyRequest,
    TooManyCollections,
    InvalidCollection,
    DuplicateCollection,
    InvalidSyncKey,
    InvalidFilterType,
    Capacity,
}

pub struct Guard<'a> {
    binding: Binding,
    closed: Option<Denial>,
    last_now: i64,
    floors: HashMap<&'a str, SyncKey>,
    key_owners: HashMap<u64, &'a str>,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_now: 0,
            floors: HashMap::new(),
            key_owners: HashMap::new(),
        })
    }

    /// Deliver committed events even without a request. Wipe can upgrade
    /// an existing revocation. Neither fence expires or can be downgraded.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if self.closed.is_none() && device.state == Some(State::Revoked) {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        match device.state {
            Some(State::Allowed) => Ok(()),
            Some(State::Quarantined) => Err(Denial::Quarantined),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    /// Execute only the complete admitted batch against the same snapshot.
    /// Supply nondecreasing server Unix seconds and one live cursor per ID.
    pub fn admit(
        &mut self,
        device: Device,
        access: Access,
        policy: Policy,
        collections: &[Collection<'_>],
        cursors: &[Cursor<'a>],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        access.require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_COLLECTIONS).contains(&policy.max_collections)
        {
            return Err(Denial::InvalidPolicy);
        }
        if collections.is_empty() {
            return Err(Denial::EmptyRequest);
        }
        if collections.len() > policy.max_collections {
            return Err(Denial::TooManyCollections);
        }
        if cursors.len() != collections.len()
            || cursors.iter().any(|cursor| cursor.binding != self.binding)
        {
            return Err(Denial::Forbidden);
        }

        let mut pending = HashMap::new();
        let mut issued = HashSet::new();
        pending
            .try_reserve(collections.len())
            .map_err(|_| Denial::Capacity)?;
        issued
            .try_reserve(collections.len())
            .map_err(|_| Denial::Capacity)?;
        for (request, cursor) in collections.iter().zip(cursors) {
            let id = cursor.collection_id;
            if !valid_id(id) || request.collection_id != id {
                return Err(Denial::InvalidCollection);
            }
            if pending.insert(id, cursor.current).is_some() {
                return Err(Denial::DuplicateCollection);
            }
            request.check(cursor.current, policy.max_filter)?;
            if !issued.insert(cursor.current.0)
                || self
                    .key_owners
                    .get(&cursor.current.0)
                    .is_some_and(|&owner| owner != id)
                || self
                    .floors
                    .get(id)
                    .is_some_and(|old| old.0 > cursor.current.0)
            {
                return Err(Denial::InvalidSyncKey);
            }
        }

        // Keep one floor per authorized folder. Never evict a live floor to
        // make room, or commit a prefix when a later collection fails.
        let additional = pending
            .keys()
            .filter(|id| !self.floors.contains_key(**id))
            .count();
        if self
            .floors
            .len()
            .checked_add(additional)
            .is_none_or(|n| n > MAX_FOLDERS)
        {
            return Err(Denial::Capacity);
        }
        self.floors
            .try_reserve(additional)
            .map_err(|_| Denial::Capacity)?;
        self.key_owners
            .try_reserve(pending.len())
            .map_err(|_| Denial::Capacity)?;
        for (id, key) in pending {
            if let Some(old) = self.floors.insert(id, key) {
                self.key_owners.remove(&old.0);
            }
            self.key_owners.insert(key.0, id);
        }
        self.last_now = now;
        Ok(())
    }
}

// Keep exact, case-sensitive FolderSync IDs. Reject the synthetic root,
// whitespace, controls, bidi formatting, invisible fillers and selectors.
fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id != "0" && !id.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_collections: 2,
        max_filter: FilterType::TwoWeeks,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn device() -> Device {
        Device {
            binding: binding(),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access() -> Access {
        let b = binding();
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            mailbox_id: b.mailbox_id,
            generation: b.generation,
            direct_owner: true,
        }
    }

    fn cursor(id: &str, key: u64) -> Cursor<'_> {
        Cursor {
            binding: binding(),
            collection_id: id,
            current: SyncKey(key),
        }
    }

    fn request(id: &str, key: u64) -> Collection<'_> {
        Collection::new(id, SyncKey(key), 4)
    }

    fn one<'a>(g: &mut Guard<'a>, id: &'a str, key: u64, now: i64) -> Result<(), Denial> {
        g.admit(
            device(),
            access(),
            POLICY,
            &[request(id, key)],
            &[cursor(id, key)],
            now,
        )
    }

    #[test]
    fn only_matching_evidence_can_read_or_set_a_fence() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(Denial::BindingMismatch)));
        }
        for foreign in [
            Binding { tenant_id: 7, ..b },
            Binding {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(7),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(ActorId::new(7).unwrap(), 3, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 7, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 3, 7).unwrap(),
                ..b
            },
        ] {
            let mut g = Guard::new(b).unwrap();
            let event = Device {
                binding: foreign,
                remote_wipe: RemoteWipe::Wiped,
                ..device()
            };
            assert_eq!(g.observe(event), Err(Denial::BindingMismatch));
            assert_eq!(one(&mut g, "in", 1, 0), Ok(()));
            assert_eq!(
                g.observe(Device {
                    state: Some(State::Revoked),
                    ..device()
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(g.observe(event), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(device()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn terminal_events_preempt_bad_access_clock_policy_and_transient_states() {
        use Denial::{Revoked, WipeFenced};
        use RemoteWipe::{Acked, Pending, Wiped};
        use State::{WipeAcknowledged, WipeExecuted, WipeRequested};
        for (state, remote_wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Revoked),
            (State::Revoked, Pending, WipeFenced),
            (State::Quarantined, Acked, WipeFenced),
            (State::Allowed, Wiped, WipeFenced),
            (WipeRequested(None), RemoteWipe::None, WipeFenced),
            (
                WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                WipeFenced,
            ),
        ] {
            let mut g = Guard::new(binding()).unwrap();
            let event = Device {
                state: Some(state),
                remote_wipe,
                ..device()
            };
            let bad = Access {
                direct_owner: false,
                ..access()
            };
            let policy = Policy {
                tenant_id: 7,
                max_collections: 0,
                ..POLICY
            };
            assert_eq!(g.admit(event, bad, policy, &[], &[], i64::MAX), Err(reason));
            for state in [
                None,
                Some(State::Quarantined),
                Some(State::Blocked),
                Some(State::Allowed),
            ] {
                let later = Device { state, ..device() };
                assert_eq!(g.admit(later, access(), POLICY, &[], &[], -1), Err(reason));
            }
            assert_eq!(
                g.observe(Device {
                    remote_wipe: Pending,
                    ..device()
                }),
                Err(WipeFenced)
            );
            assert_eq!(
                g.observe(Device {
                    state: Some(State::Revoked),
                    ..device()
                }),
                Err(WipeFenced)
            );
            assert_eq!(one(&mut g, "in", 1, 0), Err(WipeFenced));
        }
    }

    #[test]
    fn transient_posture_and_failed_direct_owner_checks_do_not_mutate_state() {
        let mut g = Guard::new(binding()).unwrap();
        for (state, reason) in [
            (None, Denial::DeviceNotAllowed),
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (Some(State::Quarantined), Denial::Quarantined),
        ] {
            let live = Device { state, ..device() };
            assert_eq!(g.admit(live, access(), POLICY, &[], &[], 9), Err(reason));
        }
        for bad in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(7),
                ..access()
            },
            Access {
                actor: ActorId::new(7).unwrap(),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(7),
                ..access()
            },
            Access {
                direct_owner: false,
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(device(), bad, POLICY, &[], &[], 9),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(one(&mut g, "in", 1, 0), Ok(()));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_advance_time() {
        let mut g = Guard::new(binding()).unwrap();
        assert_eq!(one(&mut g, "in", 1, 1), Ok(()));
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_collections: 0,
                ..POLICY
            },
            Policy {
                max_collections: MAX_COLLECTIONS + 1,
                ..POLICY
            },
            Policy {
                max_collections: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(
                    device(),
                    access(),
                    policy,
                    &[request("in", 2)],
                    &[cursor("in", 2)],
                    MAX_UNIX_SECONDS
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(one(&mut g, "in", 2, now), Err(Denial::InvalidClock));
        }
        assert_eq!(one(&mut g, "in", 1, 1), Ok(()));
        assert_eq!(one(&mut g, "in", 2, MAX_UNIX_SECONDS), Ok(()));
    }

    #[test]
    fn inclusive_cap_applies_before_deduplication_or_cursor_access() {
        let ids: Vec<_> = (1..=MAX_COLLECTIONS).map(|i| i.to_string()).collect();
        let requests: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| request(id, i as u64 + 1))
            .collect();
        let cursors: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| cursor(id, i as u64 + 1))
            .collect();
        let mut g = Guard::new(binding()).unwrap();
        assert_eq!(
            g.admit(device(), access(), POLICY, &[], &[], 1),
            Err(Denial::EmptyRequest)
        );
        assert_eq!(
            g.admit(device(), access(), POLICY, &[request("in", 1); 3], &[], 1),
            Err(Denial::TooManyCollections)
        );
        assert_eq!(
            g.admit(
                device(),
                access(),
                POLICY,
                &[request("in", 1); 2],
                &[cursor("in", 1); 2],
                1
            ),
            Err(Denial::DuplicateCollection)
        );
        let limit = Policy {
            max_collections: MAX_COLLECTIONS,
            ..POLICY
        };
        assert_eq!(
            g.admit(device(), access(), limit, &requests, &cursors, 0),
            Ok(())
        );
    }

    #[test]
    fn filter_codes_are_checked_without_narrowing_or_clamping() {
        let mut g = Guard::new(binding()).unwrap();
        for cap in 0..=7 {
            let policy = Policy {
                max_filter: FilterType::try_from(cap).unwrap(),
                ..POLICY
            };
            for code in (0..=9).chain([257, u32::MAX]) {
                let collection = Collection {
                    filter_type: code,
                    ..request("in", 1)
                };
                let result = g.admit(
                    device(),
                    access(),
                    policy,
                    &[collection],
                    &[cursor("in", 1)],
                    0,
                );
                if code <= 7 && (cap == 0 || (code > 0 && code <= cap)) {
                    assert_eq!(result, Ok(()));
                } else {
                    assert_eq!(result, Err(Denial::InvalidFilterType));
                }
            }
        }
    }

    #[test]
    fn current_keys_can_repeat_but_stale_future_and_zero_tokens_fail() {
        let mut g = Guard::new(binding()).unwrap();
        assert_eq!(one(&mut g, "in", 5, 0), Ok(()));
        assert_eq!(one(&mut g, "in", 5, 1), Ok(()));
        assert_eq!(one(&mut g, "in", 9, 2), Ok(()));
        assert_eq!(one(&mut g, "in", 5, 3), Err(Denial::InvalidSyncKey));
        assert_eq!(one(&mut g, "sent", 0, 3), Err(Denial::InvalidSyncKey));
        for invalid in [
            request("in", 5),
            request("in", 0),
            request("in", u64::MAX),
            Collection {
                sync_key_sha256: [0; 32],
                ..request("in", 9)
            },
        ] {
            assert_eq!(
                g.admit(
                    device(),
                    access(),
                    POLICY,
                    &[invalid],
                    &[cursor("in", 9)],
                    3
                ),
                Err(Denial::InvalidSyncKey)
            );
        }
        assert_eq!(one(&mut g, "sent", 2, 2), Ok(()));
        assert_eq!(one(&mut g, "in", u64::MAX, 2), Ok(()));
    }

    #[test]
    fn separate_estimates_cannot_assign_one_sync_key_to_two_folders() {
        let mut g = Guard::new(binding()).unwrap();
        assert_eq!(one(&mut g, "in", 7, 1), Ok(()));
        assert_eq!(one(&mut g, "sent", 7, 2), Err(Denial::InvalidSyncKey));
        assert_eq!(one(&mut g, "sent", 4, 1), Ok(()));
        assert_eq!(
            g.admit(
                device(),
                access(),
                POLICY,
                &[request("in", 9), request("sent", 7)],
                &[cursor("in", 9), cursor("sent", 7)],
                3
            ),
            Err(Denial::InvalidSyncKey)
        );
        assert_eq!(one(&mut g, "in", 7, 1), Ok(()));
        assert_eq!(one(&mut g, "sent", 4, 1), Ok(()));
        assert_eq!(one(&mut g, "in", 9, 2), Ok(()));
        assert_eq!(one(&mut g, "sent", 9, 3), Err(Denial::InvalidSyncKey));
        assert_eq!(g.key_owners.len(), 2);
    }

    #[test]
    fn failed_batches_commit_neither_a_prefix_nor_time() {
        let mut g = Guard::new(binding()).unwrap();
        let requests = [request("in", 7), request("sent", 8)];
        let first = cursor("in", 7);
        let second = cursor("sent", 8);
        let foreign = Binding {
            mailbox_id: MailboxId::new(9).unwrap(),
            ..binding()
        };
        for (last, reason) in [
            (
                Cursor {
                    binding: foreign,
                    ..second
                },
                Denial::Forbidden,
            ),
            (cursor("Sent", 8), Denial::InvalidCollection),
            (cursor("sent", 9), Denial::InvalidSyncKey),
        ] {
            assert_eq!(
                g.admit(device(), access(), POLICY, &requests, &[first, last], 10),
                Err(reason)
            );
        }
        assert_eq!(
            g.admit(device(), access(), POLICY, &requests, &[first], 10),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.admit(
                device(),
                access(),
                POLICY,
                &[request("in", 7), request("sent", 7)],
                &[first, cursor("sent", 7)],
                10
            ),
            Err(Denial::InvalidSyncKey)
        );
        assert!(g.floors.is_empty());
        assert_eq!(one(&mut g, "in", 1, 0), Ok(()));
        assert_eq!(
            g.admit(device(), access(), POLICY, &requests, &[first, second], 1),
            Ok(())
        );
    }

    #[test]
    fn invalid_ids_and_denials_disclose_no_request_data() {
        for id in ["", "0", " padded", "a b", &"a".repeat(MAX_ID_BYTES + 1)] {
            assert!(!valid_id(id));
        }
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!valid_id(&format!("a{c}b")));
        }
        assert!(valid_id(&"a".repeat(MAX_ID_BYTES)));
        assert!(valid_id("收件箱"));
        let mut g = Guard::new(binding()).unwrap();
        let id = "owner@example.invalid";
        let result = g.admit(
            device(),
            access(),
            POLICY,
            &[request(id, 987654)],
            &[cursor(id, 123456)],
            0,
        );
        assert_eq!(format!("{result:?}"), "Err(InvalidSyncKey)");
    }

    #[test]
    fn a_full_inventory_still_accepts_existing_collections_without_eviction() {
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|i| i.to_string()).collect();
        let mut g = Guard::new(binding()).unwrap();
        for (index, id) in ids.iter().enumerate() {
            assert_eq!(one(&mut g, id, index as u64 + 1, 0), Ok(()));
        }
        assert_eq!(one(&mut g, "extra", u64::MAX, 10), Err(Denial::Capacity));
        assert_eq!(one(&mut g, "1", u64::MAX, 0), Ok(()));
        assert_eq!(one(&mut g, "1", 1, 0), Err(Denial::InvalidSyncKey));
    }
}
