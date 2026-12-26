//! Strict admission for decoded mail Sync windows. Serialize one guard per
//! enrollment with the shared key issuer and access changes. Restore committed
//! folder cursors and replay terminal evidence before serving any requests.
//! The caller owns live folder grants, provisioning, the shared SyncBudget,
//! and atomic persistence of the encoded response, cursor and issuer.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::ActorId;
use setjoin_http_wire::{
    eas_activesync_air_filter::{FilterType, SyncOptions},
    eas_folder_sync::MAX_FOLDERS,
    eas_sync::{RemoteWipe, SyncKey, MAX_WINDOW_SIZE},
    wbxml::MAX_BODY_BYTES,
};
use std::collections::{HashMap, HashSet};

const MAX_FOLDER_BYTES: usize = 256;
// The wire planner's UTC calendar ends at 9999-12-31T23:59:59Z.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_window_size: u32,
    pub max_filter: FilterType,
    pub max_truncation_bytes: u32,
    /// Includes framing, metadata and all other collections in the response.
    pub max_response_bytes: usize,
}

/// Server evidence refreshed for each request. Resolve the folder grant
/// independently of the client's collection ID.
pub struct Access<'a> {
    device: Device,
    tenant_id: Option<i64>,
    actor: ActorId,
    direct: bool,
    folder_id: &'a str,
}

impl<'a> Access<'a> {
    pub fn for_user(user: &UserPrincipal, device: Device, folder_id: &'a str) -> Self {
        Self {
            device,
            tenant_id: user.domain_id(),
            actor: user.user(),
            direct: user.generation().0 != 0
                && !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            folder_id,
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.tenant_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub folder_id: &'a str,
    pub presented: SyncKey,
    pub options: SyncOptions,
}

/// Use these options for both the query cutoff and wire planner. Only the
/// response encoder and cursor store should receive the new key.
#[must_use]
pub struct Window {
    pub options: SyncOptions,
    pub body_bytes: usize,
    pub next_key: SyncKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    InvalidFolder,
    InvalidSyncKey,
    KeyExhausted,
    InvalidWindowSize,
    InvalidFilterType,
    InvalidTruncationSize,
    InvalidBudget,
    Capacity,
}

pub struct Guard<'a> {
    binding: Binding,
    closed: Option<Denial>,
    last_admitted: i64,
    last_issued: SyncKey,
    folders: HashMap<&'a str, SyncKey>,
}

// Preserve the exact server ID, including case and visible Unicode. Exclude
// the synthetic root, padded IDs, controls, format characters and fillers.
fn valid_folder(id: &str) -> bool {
    (1..=MAX_FOLDER_BYTES).contains(&id.len())
        && id != "0"
        && id.trim() == id
        && !id.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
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

impl<'a> Guard<'a> {
    /// Restore the authenticated enrollment's bounded inventory. Zero is
    /// reserved for new folders. Nonzero keys belong to exactly one folder.
    pub fn new(
        binding: Binding,
        last_issued: SyncKey,
        cursors: &[(&'a str, SyncKey)],
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        if cursors.len() > MAX_FOLDERS {
            return Err(Denial::Capacity);
        }
        let mut folders = HashMap::new();
        let mut issued = HashSet::new();
        folders
            .try_reserve(cursors.len())
            .map_err(|_| Denial::Capacity)?;
        issued
            .try_reserve(cursors.len())
            .map_err(|_| Denial::Capacity)?;
        for &(id, key) in cursors {
            if !valid_folder(id) || folders.insert(id, key).is_some() {
                return Err(Denial::InvalidFolder);
            }
            if key.0 > last_issued.0 || (key.0 != 0 && !issued.insert(key.0)) {
                return Err(Denial::InvalidSyncKey);
            }
        }
        Ok(Self {
            binding,
            closed: None,
            last_admitted: 0,
            last_issued,
            folders,
        })
    }

    /// Deliver committed device events even when there is no active Sync.
    /// A wipe supersedes revocation. Neither fence expires or can be cleared.
    pub fn refresh(&mut self, device: Device) -> Result<(), Denial> {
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
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Supply the current device-wide issuer, reserved response bytes and
    /// nondecreasing server Unix seconds. Other commands may advance the
    /// issuer between windows. Never advance a cursor on a denied request.
    pub fn admit(
        &mut self,
        access: Access<'_>,
        policy: Policy,
        request: Request<'_>,
        last_issued: SyncKey,
        reserved_bytes: usize,
        now: i64,
    ) -> Result<Window, Denial> {
        access.require_direct_user(self.binding)?;
        // Observe matching terminal evidence even on an otherwise invalid
        // request once the direct caller binding is verified.
        let status = self.refresh(access.device);
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        status?;
        if !(self.last_admitted..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if !valid_folder(request.folder_id) || access.folder_id != request.folder_id {
            return Err(Denial::InvalidFolder);
        }
        let (options, body_bytes) = policy.check(request.options, reserved_bytes)?;
        if last_issued.0 < self.last_issued.0 {
            return Err(Denial::InvalidSyncKey);
        }
        let next_key = SyncKey(last_issued.0.checked_add(1).ok_or(Denial::KeyExhausted)?);
        let current = self
            .folders
            .get_mut(request.folder_id)
            .ok_or(Denial::InvalidFolder)?;
        if request.presented != *current {
            return Err(Denial::InvalidSyncKey);
        }
        // This strictly increasing cursor permanently excludes every spent
        // key. Stale client input cannot reset it or revoke other folders.
        *current = next_key;
        self.last_issued = next_key;
        self.last_admitted = now;
        Ok(Window {
            options,
            body_bytes,
            next_key,
        })
    }
}

impl Policy {
    fn check(
        self,
        mut options: SyncOptions,
        reserved: usize,
    ) -> Result<(SyncOptions, usize), Denial> {
        if !(1..=MAX_WINDOW_SIZE).contains(&self.max_window_size)
            || self.max_filter == FilterType::All
            || !usize::try_from(self.max_truncation_bytes)
                .is_ok_and(|n| (1..=MAX_BODY_BYTES).contains(&n))
            || !(1..=MAX_BODY_BYTES).contains(&self.max_response_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=self.max_window_size).contains(&options.window_size) {
            return Err(Denial::InvalidWindowSize);
        }
        // Only finite wire codes are ordered by lookback. Zero means all time.
        if options.filter_type == FilterType::All
            || options.filter_type as u8 > self.max_filter as u8
        {
            return Err(Denial::InvalidFilterType);
        }
        // Omission uses the tenant limit. Explicit zero requests an empty body.
        let size = options.truncation_size.unwrap_or(self.max_truncation_bytes);
        if size > self.max_truncation_bytes {
            return Err(Denial::InvalidTruncationSize);
        }
        options.truncation_size = Some(size);
        let count = usize::try_from(options.window_size).map_err(|_| Denial::InvalidBudget)?;
        let bytes = usize::try_from(size).map_err(|_| Denial::InvalidBudget)?;
        let body_bytes = count.checked_mul(bytes).ok_or(Denial::InvalidBudget)?;
        let total = reserved
            .checked_add(body_bytes)
            .ok_or(Denial::InvalidBudget)?;
        if total > self.max_response_bytes {
            return Err(Denial::InvalidBudget);
        }
        Ok((options, body_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::eas_activesync_air_filter::{BodyType, Conflict, MimeSupport};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_window_size: 4,
        max_filter: FilterType::TwoWeeks,
        max_truncation_bytes: 8,
        max_response_bytes: 64,
    };
    const REQUEST: Request<'static> = Request {
        folder_id: "Inbox",
        presented: SyncKey(0),
        options: SyncOptions {
            window_size: 4,
            filter_type: FilterType::TwoWeeks,
            truncation_size: None,
            body_type: Some(BodyType::Mime),
            mime_support: MimeSupport::SmimeOnly,
            conflict: Conflict::ClientWins,
        },
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn access() -> Access<'static> {
        let binding = binding(1, 2, 3, 4);
        Access {
            device: Device {
                binding,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            tenant_id: Some(binding.tenant_id),
            actor: binding.enrollment.owner,
            direct: true,
            folder_id: REQUEST.folder_id,
        }
    }

    fn guard() -> Guard<'static> {
        Guard::new(
            access().device.binding,
            SyncKey(7),
            &[("Inbox", SyncKey(0)), ("Sent", SyncKey(5))],
        )
        .unwrap()
    }

    #[test]
    fn matching_terminal_events_preempt_every_nonterminal_state_and_bad_clock() {
        use Denial::{Revoked, WipeFenced};
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (None, RemoteWipe::Pending, WipeFenced),
            (Some(State::Blocked), RemoteWipe::Acked, WipeFenced),
            (Some(State::Revoked), RemoteWipe::Wiped, WipeFenced),
        ] {
            for now in [i64::MIN, -1, 0, i64::MAX] {
                let mut guard = guard();
                let _window = guard
                    .admit(access(), POLICY, REQUEST, SyncKey(7), 0, 1)
                    .unwrap();
                let mut stopped = access();
                stopped.device.state = state;
                stopped.device.remote_wipe = remote_wipe;
                let bad = Policy {
                    max_window_size: 0,
                    ..POLICY
                };
                assert_eq!(
                    guard
                        .admit(stopped, bad, REQUEST, SyncKey(u64::MAX), usize::MAX, now)
                        .err(),
                    Some(reason)
                );
                for state in [
                    None,
                    Some(State::Blocked),
                    Some(State::Quarantined),
                    Some(State::Allowed),
                ] {
                    let mut later = access();
                    later.device.state = state;
                    later.folder_id = "Sent";
                    let sent = Request {
                        folder_id: "Sent",
                        presented: SyncKey(5),
                        ..REQUEST
                    };
                    assert_eq!(
                        guard.admit(later, POLICY, sent, SyncKey(8), 0, -1).err(),
                        Some(reason)
                    );
                }
                assert_eq!(guard.refresh(access().device), Err(reason));
                let wipe = Device {
                    remote_wipe: RemoteWipe::Pending,
                    ..access().device
                };
                assert_eq!(guard.refresh(wipe), Err(WipeFenced));
                let revoked = Device {
                    state: Some(State::Revoked),
                    ..access().device
                };
                assert_eq!(guard.refresh(revoked), Err(WipeFenced));
            }
        }
    }

    #[test]
    fn only_matching_evidence_can_install_or_see_a_fence() {
        let mut guard = guard();
        for other in [
            binding(2, 2, 3, 4),
            binding(1, 3, 3, 4),
            binding(1, 2, 4, 4),
            binding(1, 2, 3, 5),
        ] {
            let mut foreign = access();
            foreign.device.binding = other;
            foreign.device.remote_wipe = RemoteWipe::Pending;
            assert_eq!(
                guard
                    .admit(foreign, POLICY, REQUEST, SyncKey(7), 0, 0)
                    .err(),
                Some(Denial::BindingMismatch)
            );
        }
        assert_eq!(guard.refresh(access().device), Ok(()));
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        let mut stopped = access();
        stopped.device.state = Some(State::Revoked);
        assert_eq!(
            guard
                .admit(stopped, foreign, REQUEST, SyncKey(7), 0, -1)
                .err(),
            Some(Denial::BindingMismatch)
        );
        assert_eq!(guard.refresh(access().device), Err(Denial::Revoked));
        let other = Device {
            binding: binding(1, 2, 3, 5),
            ..access().device
        };
        assert_eq!(guard.refresh(other), Err(Denial::BindingMismatch));
    }

    #[test]
    fn direct_owner_live_allow_and_exact_folder_grant_are_required() {
        let mut guard = guard();
        for foreign in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                tenant_id: None,
                ..access()
            },
            Access {
                tenant_id: Some(2),
                ..access()
            },
            Access {
                actor: ActorId::new(9).unwrap(),
                ..access()
            },
        ] {
            assert_eq!(
                guard
                    .admit(foreign, POLICY, REQUEST, SyncKey(7), 0, 1)
                    .err(),
                Some(Denial::BindingMismatch)
            );
        }
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let mut denied = access();
            denied.device.state = state;
            assert_eq!(
                guard.admit(denied, POLICY, REQUEST, SyncKey(7), 0, 1).err(),
                Some(Denial::DeviceNotAllowed)
            );
        }
        let wrong = Access {
            folder_id: "Sent",
            ..access()
        };
        assert_eq!(
            guard.admit(wrong, POLICY, REQUEST, SyncKey(7), 0, 1).err(),
            Some(Denial::InvalidFolder)
        );
        assert!(guard
            .admit(access(), POLICY, REQUEST, SyncKey(7), 0, 0)
            .is_ok());
    }

    #[test]
    fn restoration_rejects_invalid_bindings_keys_ids_and_excess_inventory() {
        let owner = access().device.binding;
        let last = SyncKey(7);
        for tenant_id in [0, -1] {
            assert!(matches!(
                Guard::new(Binding { tenant_id, ..owner }, last, &[]),
                Err(Denial::BindingMismatch)
            ));
        }
        for id in [
            "",
            "0",
            " a",
            "a\t",
            "\0",
            "\u{85}",
            "\u{202e}",
            "\u{200b}",
            "\u{034f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e0fff}",
            &"x".repeat(MAX_FOLDER_BYTES + 1),
        ] {
            assert!(matches!(
                Guard::new(owner, last, &[(id, last)]),
                Err(Denial::InvalidFolder)
            ));
        }
        assert!(Guard::new(owner, last, &[(&"x".repeat(MAX_FOLDER_BYTES), last)]).is_ok());
        assert!(matches!(
            Guard::new(owner, last, &[("a", last), ("a", SyncKey(0))]),
            Err(Denial::InvalidFolder)
        ));
        assert!(matches!(
            Guard::new(owner, last, &[("a", last), ("b", last)]),
            Err(Denial::InvalidSyncKey)
        ));
        assert!(matches!(
            Guard::new(owner, last, &[("a", SyncKey(8))]),
            Err(Denial::InvalidSyncKey)
        ));
        let too_many = vec![("a", last); MAX_FOLDERS + 1];
        assert!(matches!(
            Guard::new(owner, last, &too_many),
            Err(Denial::Capacity)
        ));
    }

    #[test]
    fn lookup_is_exact_and_denials_disclose_no_identifiers() {
        let owner = access().device.binding;
        let id = "A\u{754c}";
        let last = SyncKey(987654);
        let mut guard = Guard::new(owner, last, &[(id, last)]).unwrap();
        for folder_id in [
            "a\u{754c}",
            "A\u{115f}\u{754c}",
            "A\u{fe0f}\u{754c}",
            "A\u{e0100}\u{754c}",
        ] {
            let grant = Access {
                folder_id,
                ..access()
            };
            let request = Request {
                folder_id,
                presented: last,
                ..REQUEST
            };
            let denial = guard
                .admit(grant, POLICY, request, last, 0, 0)
                .err()
                .unwrap();
            assert_eq!(format!("{denial:?}"), "InvalidFolder");
        }
        let grant = Access {
            folder_id: id,
            ..access()
        };
        let request = Request {
            folder_id: id,
            ..REQUEST
        };
        let denial = guard
            .admit(grant, POLICY, request, last, 0, 0)
            .err()
            .unwrap();
        assert_eq!(format!("{denial:?}"), "InvalidSyncKey");
        let grant = Access {
            folder_id: id,
            ..access()
        };
        let request = Request {
            presented: last,
            ..request
        };
        assert!(guard.admit(grant, POLICY, request, last, 0, 0).is_ok());
    }

    #[test]
    fn per_folder_cursors_never_accept_resets_replays_or_an_issuer_rollback() {
        let mut guard = guard();
        let first = guard
            .admit(access(), POLICY, REQUEST, SyncKey(9), 0, 0)
            .unwrap();
        assert!(first.next_key == SyncKey(10));
        let sent = Request {
            folder_id: "Sent",
            presented: SyncKey(5),
            ..REQUEST
        };
        for (request, issuer) in [
            (REQUEST, 10),
            (
                Request {
                    presented: SyncKey(5),
                    ..REQUEST
                },
                10,
            ),
            (
                Request {
                    presented: SyncKey(11),
                    ..REQUEST
                },
                11,
            ),
            (
                Request {
                    presented: first.next_key,
                    ..sent
                },
                10,
            ),
            (sent, 9),
        ] {
            let grant = Access {
                folder_id: request.folder_id,
                ..access()
            };
            assert_eq!(
                guard
                    .admit(grant, POLICY, request, SyncKey(issuer), 0, 1)
                    .err(),
                Some(Denial::InvalidSyncKey)
            );
        }
        let grant = Access {
            folder_id: "Sent",
            ..access()
        };
        let second = guard
            .admit(grant, POLICY, sent, first.next_key, 0, 0)
            .unwrap();
        assert!(second.next_key == SyncKey(11));
        let next = Request {
            presented: first.next_key,
            ..REQUEST
        };
        assert_eq!(
            guard
                .admit(access(), POLICY, next, SyncKey(u64::MAX), 0, 1)
                .err(),
            Some(Denial::KeyExhausted)
        );
        let last = guard
            .admit(access(), POLICY, next, second.next_key, 0, 0)
            .unwrap();
        assert!(last.next_key == SyncKey(12));
        assert_eq!(
            guard
                .admit(access(), POLICY, next, last.next_key, 0, 0)
                .err(),
            Some(Denial::InvalidSyncKey)
        );
    }

    #[test]
    fn lookback_is_finite_and_inclusive_for_every_wire_code() {
        for limit in 1..=7 {
            let policy = Policy {
                max_filter: FilterType::try_from(limit).unwrap(),
                ..POLICY
            };
            for code in 0..=7 {
                let options = SyncOptions {
                    filter_type: FilterType::try_from(code).unwrap(),
                    ..REQUEST.options
                };
                let result = policy.check(options, 0);
                if (1..=limit).contains(&code) {
                    assert_eq!(result.unwrap().0.filter_type, options.filter_type);
                } else {
                    assert_eq!(result, Err(Denial::InvalidFilterType));
                }
            }
        }
    }

    #[test]
    fn invalid_policy_never_silently_narrows_the_request() {
        let mut guard = guard();
        for policy in [
            Policy {
                max_window_size: 0,
                ..POLICY
            },
            Policy {
                max_window_size: MAX_WINDOW_SIZE + 1,
                ..POLICY
            },
            Policy {
                max_filter: FilterType::All,
                ..POLICY
            },
            Policy {
                max_truncation_bytes: 0,
                ..POLICY
            },
            Policy {
                max_truncation_bytes: u32::MAX,
                ..POLICY
            },
            Policy {
                max_response_bytes: 0,
                ..POLICY
            },
            Policy {
                max_response_bytes: MAX_BODY_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard
                    .admit(access(), policy, REQUEST, SyncKey(7), 0, 1)
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        assert!(guard
            .admit(access(), POLICY, REQUEST, SyncKey(7), 0, 0)
            .is_ok());
    }

    #[test]
    fn explicit_sizes_are_exact_and_omission_is_bounded() {
        for (size, bytes) in [(None, 8), (Some(0), 0), (Some(1), 1), (Some(8), 8)] {
            let mut request = REQUEST;
            request.options.truncation_size = size;
            let window = guard()
                .admit(access(), POLICY, request, SyncKey(7), 32, 0)
                .unwrap();
            assert_eq!(window.body_bytes, 4 * bytes as usize);
            assert_eq!(
                window.options,
                SyncOptions {
                    truncation_size: Some(bytes),
                    ..request.options
                }
            );
        }
    }

    #[test]
    fn invalid_windows_overflow_and_clock_errors_leave_the_cursor_untouched() {
        use Denial::{InvalidBudget, InvalidTruncationSize, InvalidWindowSize};
        let mut guard = guard();
        for (count, size, reserved, denial) in [
            (0, 1, 0, InvalidWindowSize),
            (5, 1, 0, InvalidWindowSize),
            (u32::MAX, 1, 0, InvalidWindowSize),
            (1, 9, 0, InvalidTruncationSize),
            (1, u32::MAX, 0, InvalidTruncationSize),
            (4, 8, 33, InvalidBudget),
            (1, 1, usize::MAX, InvalidBudget),
        ] {
            let mut request = REQUEST;
            request.options.window_size = count;
            request.options.truncation_size = Some(size);
            assert_eq!(
                guard
                    .admit(access(), POLICY, request, SyncKey(7), reserved, 10)
                    .err(),
                Some(denial)
            );
        }
        let first = guard
            .admit(access(), POLICY, REQUEST, SyncKey(7), 32, 2)
            .unwrap();
        let next = Request {
            presented: first.next_key,
            ..REQUEST
        };
        for now in [-1, 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard
                    .admit(access(), POLICY, next, first.next_key, 0, now)
                    .err(),
                Some(Denial::InvalidClock)
            );
        }
        assert!(guard
            .admit(access(), POLICY, next, first.next_key, 0, 2)
            .is_ok());
    }
}
