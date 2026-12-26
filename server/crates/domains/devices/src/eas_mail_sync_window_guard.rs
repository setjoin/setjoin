//! Mail Sync for one authenticated enrollment. Serialize planning and delivery
//! with access changes and restore terminal fences before serving requests.
//! The host owns provisioning, collection grants, the shared SyncBudget and
//! SyncKey commits. Refresh device evidence and policy for every page.
#![forbid(unsafe_code)]

pub use crate::eas_ping_backoff_guard::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::{
    eas_activesync_air_filter::{
        self as air, Change, FilterType, PlannedChange, SyncOptions, UtcDateTime, MAX_WINDOW_SIZE,
    },
    eas_sync::RemoteWipe,
    wbxml::MAX_BODY_BYTES,
};

/// Trusted, inclusive organization ceilings. Only an explicit All permits
/// unbounded history. Plain-text fallback shares the aggregate MIME budget.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_filter: FilterType,
    pub max_items: u32,
    pub max_truncation_bytes: u32,
    pub max_mime_bytes: usize,
}

/// Authorized, ordered server changes and space reserved for WBXML framing,
/// metadata and other collections in the same response.
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub changes: &'a [Change<'a>],
    pub reserved_bytes: usize,
}

/// Indices are relative to the supplied snapshot. Keep only the offset for
/// continuation so the wire cursor cannot bypass a subsequent access check.
pub struct Batch<'a> {
    pub changes: Vec<PlannedChange<'a>>,
    pub next_offset: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    AllDisallowed,
    InvalidWindowSize,
    InvalidBudget,
    InvalidSnapshot,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_admitted: UtcDateTime,
}

fn epoch() -> Result<UtcDateTime, Denial> {
    UtcDateTime::new(1970, 1, 1, 0).map_err(|_| Denial::InvalidClock)
}

impl Guard {
    /// Bind the authenticated tenant, owner, canonical device and generation.
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_admitted: epoch()?,
        })
    }

    fn authorize(&mut self, device: Device, now: UtcDateTime) -> Result<(), Denial> {
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        let stop = if wipe || self.closed == Some(Denial::WipeFenced) {
            Some(Denial::WipeFenced)
        } else if device.state == Some(State::Revoked) {
            Some(Denial::Revoked)
        } else {
            self.closed
        };
        if let Some(reason) = stop {
            // A rollback cannot reopen access. Pre-epoch input never mutates state.
            if now >= epoch()? {
                self.closed = Some(reason);
            }
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if now < self.last_admitted {
            return Err(Denial::InvalidClock);
        }
        Ok(())
    }

    /// Preflight before loading mail. Use the returned FilterType's UTC
    /// cutoff for the query and call `admit` immediately before dispatch.
    pub fn window(
        &mut self,
        device: Device,
        policy: Policy,
        request: SyncOptions,
        now: UtcDateTime,
    ) -> Result<SyncOptions, Denial> {
        // Foreign evidence must neither reveal nor latch this enrollment's fence.
        if device.binding != self.binding || policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        self.authorize(device, now)?;
        if !(1..=MAX_WINDOW_SIZE).contains(&policy.max_items)
            || !usize::try_from(policy.max_truncation_bytes)
                .is_ok_and(|size| (1..=MAX_BODY_BYTES).contains(&size))
            || !(1..=MAX_BODY_BYTES).contains(&policy.max_mime_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if request.window_size == 0 {
            return Err(Denial::InvalidWindowSize);
        }
        // Only the finite wire codes are ordered by increasing lookback.
        let filter_type = match (request.filter_type, policy.max_filter) {
            (requested, FilterType::All) => requested,
            (FilterType::All, _) => return Err(Denial::AllDisallowed),
            (requested, cap) if requested as u8 > cap as u8 => cap,
            (requested, _) => requested,
        };
        let limit = policy
            .max_truncation_bytes
            .min(u32::try_from(policy.max_mime_bytes).map_err(|_| Denial::InvalidPolicy)?);
        Ok(SyncOptions {
            filter_type,
            window_size: request.window_size.min(policy.max_items),
            truncation_size: Some(request.truncation_size.unwrap_or(limit).min(limit)),
            ..request
        })
    }

    /// Plan only the bounded page. The wire planner checks the snapshot count,
    /// filters by received time, truncates on UTF-8 boundaries for text and
    /// charges actual prefix bytes before including each change.
    pub fn admit<'a>(
        &mut self,
        device: Device,
        policy: Policy,
        request: SyncOptions,
        now: UtcDateTime,
        snapshot: Snapshot<'a>,
    ) -> Result<Batch<'a>, Denial> {
        if snapshot.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let options = self.window(device, policy, request, now)?;
        let budget = MAX_BODY_BYTES
            .checked_sub(snapshot.reserved_bytes)
            .filter(|&bytes| bytes > 0)
            .ok_or(Denial::InvalidBudget)?
            .min(policy.max_mime_bytes);
        let page = air::plan_sync(snapshot.changes, options, now, budget)
            .map_err(|_| Denial::InvalidSnapshot)?;
        self.last_admitted = now;
        Ok(Batch {
            changes: page.changes,
            next_offset: page.next_cursor.map(air::Cursor::offset),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use air::{Body, BodyType, Conflict, MimeSupport};
    use setjoin_contracts::ids::ActorId;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_filter: FilterType::TwoWeeks,
        max_items: 2,
        max_truncation_bytes: 5,
        max_mime_bytes: 8,
    };
    const REQUEST: SyncOptions = SyncOptions {
        window_size: u32::MAX,
        filter_type: FilterType::OneMonth,
        conflict: Conflict::ServerWins,
        mime_support: MimeSupport::All,
        body_type: Some(BodyType::Mime),
        truncation_size: None,
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture() -> (Guard, Device) {
        let device = Device {
            binding: binding(1, 2, 3, 4),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        };
        (Guard::new(device.binding).unwrap(), device)
    }

    fn now() -> UtcDateTime {
        UtcDateTime::new(2024, 3, 31, 123).unwrap()
    }

    fn mail() -> Change<'static> {
        Change {
            received_at: now(),
            client_changed: false,
            text: "a\t\r\n界",
            mime: Some(b"abcdef"),
            is_smime: false,
        }
    }

    fn snapshot<'a>(changes: &'a [Change<'a>]) -> Snapshot<'a> {
        Snapshot {
            binding: binding(1, 2, 3, 4),
            changes,
            reserved_bytes: 256,
        }
    }

    #[test]
    fn foreign_evidence_cannot_disclose_or_latch_a_fence() {
        let (mut guard, device) = fixture();
        for tenant in [0, -1] {
            assert!(matches!(
                Guard::new(binding(tenant, 2, 3, 4)),
                Err(Denial::BindingMismatch)
            ));
        }
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..device
        };
        for foreign in [
            binding(2, 2, 3, 4),
            binding(1, 3, 3, 4),
            binding(1, 2, 4, 4),
            binding(1, 2, 3, 5),
        ] {
            let other = Device {
                binding: foreign,
                ..wipe
            };
            assert_eq!(
                guard.window(other, POLICY, REQUEST, now()),
                Err(Denial::BindingMismatch)
            );
            let wrong = Snapshot {
                binding: foreign,
                ..snapshot(&[])
            };
            assert!(matches!(
                guard.admit(wipe, POLICY, REQUEST, now(), wrong),
                Err(Denial::BindingMismatch)
            ));
        }
        let other = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.window(wipe, other, REQUEST, now()),
            Err(Denial::BindingMismatch)
        );
        assert!(guard.window(device, POLICY, REQUEST, now()).is_ok());
    }

    #[test]
    fn terminal_stops_preempt_bad_options_and_survive_stale_allowed_evidence() {
        use Denial::{Revoked, WipeFenced};
        for (state, remote_wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Revoked),
            (State::WipeRequested(None), RemoteWipe::None, WipeFenced),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                WipeFenced,
            ),
            (State::Revoked, RemoteWipe::Pending, WipeFenced),
            (State::Allowed, RemoteWipe::Acked, WipeFenced),
            (State::Allowed, RemoteWipe::Wiped, WipeFenced),
        ] {
            let (mut guard, device) = fixture();
            let changes = [mail(); 2];
            let page = guard
                .admit(device, POLICY, REQUEST, now(), snapshot(&changes))
                .unwrap();
            assert_eq!(page.next_offset, Some(1));
            let stopped = Device {
                state: Some(state),
                remote_wipe,
                ..device
            };
            let bad = Policy {
                max_items: 0,
                ..POLICY
            };
            assert!(matches!(
                guard.admit(stopped, bad, SyncOptions::default(), epoch().unwrap(), snapshot(&[])),
                Err(error) if error == reason
            ));
            assert_eq!(guard.window(device, POLICY, REQUEST, now()), Err(reason));
            let wipe = Device {
                remote_wipe: RemoteWipe::Pending,
                ..device
            };
            assert_eq!(guard.window(wipe, POLICY, REQUEST, now()), Err(WipeFenced));
            assert_eq!(
                guard.window(stopped, POLICY, REQUEST, now()),
                Err(WipeFenced)
            );
        }
    }

    #[test]
    fn live_allow_and_nonnegative_nondecreasing_time_are_required() {
        let (mut guard, device) = fixture();
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            assert_eq!(
                guard.window(Device { state, ..device }, POLICY, REQUEST, now()),
                Err(Denial::DeviceNotAllowed)
            );
        }
        let before = UtcDateTime::new(1969, 12, 31, 86_399_999).unwrap();
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..device
        };
        assert_eq!(
            guard.window(wipe, POLICY, REQUEST, before),
            Err(Denial::WipeFenced)
        );
        assert_eq!(
            guard.window(device, POLICY, REQUEST, before),
            Err(Denial::InvalidClock)
        );
        let first = epoch().unwrap();
        for time in [first, now(), now()] {
            assert!(guard
                .admit(device, POLICY, REQUEST, time, snapshot(&[]))
                .is_ok());
        }
        assert_eq!(
            guard.window(device, POLICY, REQUEST, first),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn all_requires_explicit_permission_and_finite_windows_never_expand() {
        let (mut guard, device) = fixture();
        for code in 0..=7 {
            let filter_type = FilterType::try_from(code).unwrap();
            let request = SyncOptions {
                filter_type,
                ..REQUEST
            };
            let uncapped = Policy {
                max_filter: FilterType::All,
                ..POLICY
            };
            let options = guard.window(device, uncapped, request, now()).unwrap();
            assert_eq!(options.filter_type, filter_type);
            let result = guard.window(device, POLICY, request, now());
            if code == 0 {
                assert_eq!(result, Err(Denial::AllDisallowed));
            } else {
                assert_eq!(
                    result.unwrap(),
                    SyncOptions {
                        filter_type: if code <= 4 {
                            filter_type
                        } else {
                            POLICY.max_filter
                        },
                        window_size: 2,
                        truncation_size: Some(5),
                        ..request
                    }
                );
            }
        }
    }

    #[test]
    fn invalid_ceilings_and_empty_windows_fail_closed() {
        let (mut guard, device) = fixture();
        for bad in [
            Policy {
                max_items: 0,
                ..POLICY
            },
            Policy {
                max_items: MAX_WINDOW_SIZE + 1,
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
                max_mime_bytes: 0,
                ..POLICY
            },
            Policy {
                max_mime_bytes: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.window(device, bad, REQUEST, now()),
                Err(Denial::InvalidPolicy)
            );
        }
        let zero = SyncOptions {
            window_size: 0,
            ..REQUEST
        };
        assert_eq!(
            guard.window(device, POLICY, zero, now()),
            Err(Denial::InvalidWindowSize)
        );
    }

    #[test]
    fn cutoff_is_inclusive_and_future_mail_is_withheld() {
        let (mut guard, device) = fixture();
        let policy = Policy {
            max_filter: FilterType::OneMonth,
            ..POLICY
        };
        let request = SyncOptions {
            filter_type: FilterType::SixMonths,
            ..REQUEST
        };
        let changes = [
            Change {
                received_at: UtcDateTime::new(2024, 2, 29, 122).unwrap(),
                ..mail()
            },
            Change {
                received_at: UtcDateTime::new(2024, 2, 29, 123).unwrap(),
                ..mail()
            },
            Change {
                received_at: UtcDateTime::new(2024, 3, 31, 124).unwrap(),
                ..mail()
            },
        ];
        let batch = guard
            .admit(device, policy, request, now(), snapshot(&changes))
            .unwrap();
        assert_eq!(
            batch.changes.as_slice(),
            &[PlannedChange {
                index: 1,
                body: Body::Mime(b"abcde"),
                estimated_data_size: 6,
                truncated: true,
            }]
        );
        assert_eq!(batch.next_offset, None);
    }

    #[test]
    fn actual_mime_prefixes_and_item_count_bound_each_page() {
        let (mut guard, device) = fixture();
        let changes = [mail(); 3];
        for (window_size, truncation_size, count, expected) in [
            (1, Some(2), 1, b"ab".as_slice()),
            (3, Some(0), 2, b""),
            (3, Some(4), 2, b"abcd"),
            (3, Some(u32::MAX), 1, b"abcde"),
            (3, None, 1, b"abcde"),
        ] {
            let request = SyncOptions {
                window_size,
                truncation_size,
                ..REQUEST
            };
            let batch = guard
                .admit(device, POLICY, request, now(), snapshot(&changes))
                .unwrap();
            assert_eq!(batch.next_offset, Some(count));
            assert_eq!(batch.changes.len(), count);
            for planned in batch.changes {
                assert_eq!(planned.body, Body::Mime(expected));
                assert!(planned.truncated);
            }
        }
    }

    #[test]
    fn tighter_live_budget_also_bounds_a_single_body_on_continuation() {
        let (mut guard, device) = fixture();
        let changes = [mail(); 2];
        let first = guard
            .admit(device, POLICY, REQUEST, now(), snapshot(&changes))
            .unwrap();
        let remaining = changes.get(first.next_offset.unwrap()..).unwrap();
        let tighter = Policy {
            max_mime_bytes: 3,
            ..POLICY
        };
        let options = guard.window(device, tighter, REQUEST, now()).unwrap();
        assert_eq!(options.truncation_size, Some(3));
        let last = guard
            .admit(device, tighter, REQUEST, now(), snapshot(remaining))
            .unwrap();
        assert_eq!(last.next_offset, None);
        assert_eq!(last.changes.len(), 1);
        assert_eq!(
            last.changes.first().map(|item| item.body),
            Some(Body::Mime(b"abc"))
        );
    }

    #[test]
    fn text_fallback_preserves_utf8_and_charges_the_same_budget() {
        let (mut guard, device) = fixture();
        let changes = [Change {
            mime: None,
            ..mail()
        }; 2];
        let page = guard
            .admit(device, POLICY, REQUEST, now(), snapshot(&changes))
            .unwrap();
        assert_eq!(page.changes.len(), 2);
        assert_eq!(page.next_offset, None);
        for item in page.changes {
            assert_eq!(item.body, Body::PlainText("a\t\r\n"));
            assert!(item.truncated);
        }
    }

    #[test]
    fn bad_snapshots_and_overflow_do_not_advance_the_clock() {
        let (mut guard, device) = fixture();
        for reserved_bytes in [MAX_BODY_BYTES, usize::MAX] {
            let data = Snapshot {
                reserved_bytes,
                ..snapshot(&[])
            };
            assert!(matches!(
                guard.admit(device, POLICY, REQUEST, now(), data),
                Err(Denial::InvalidBudget)
            ));
        }
        let bad = Change {
            mime: None,
            text: "a\0b",
            ..mail()
        };
        assert!(matches!(
            guard.admit(device, POLICY, REQUEST, now(), snapshot(&[bad])),
            Err(Denial::InvalidSnapshot)
        ));
        let changes = [Change {
            received_at: epoch().unwrap(),
            ..mail()
        }];
        let data = Snapshot {
            reserved_bytes: MAX_BODY_BYTES - 1,
            ..snapshot(&changes)
        };
        let page = guard
            .admit(device, POLICY, REQUEST, epoch().unwrap(), data)
            .unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(
            page.changes.first().map(|item| item.body),
            Some(Body::Mime(b"a"))
        );
    }
}
