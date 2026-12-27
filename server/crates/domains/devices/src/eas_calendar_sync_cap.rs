//! Calendar Sync admission for one authenticated enrollment. Serialize the
//! guard with access changes and delivery, restoring terminal fences on restart.
//! Use the window to bound the authorized query and recurrence expansion, then
//! recheck the entire page with fresh evidence immediately before dispatch.
//! The host owns provisioning, the shared SyncBudget, collection grants,
//! expansion work limits, WBXML byte limits and SyncKey commits.
#![forbid(unsafe_code)]

pub use crate::eas_ping_backoff_guard::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_activesync_air_filter::{FilterType, UtcDateTime, MAX_WINDOW_SIZE};
use setjoin_http_wire::eas_sync::RemoteWipe;

pub const MAX_ATTENDEES: usize = 256;
pub const MAX_ATTACHMENTS: usize = 100;
pub const MAX_RECURRING_INSTANCES: usize = 256;

/// Trusted response ceilings. Count all entries, including duplicates, across
/// all events and expanded occurrences. Only the event limit must be positive.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_filter: FilterType,
    pub max_events: u32,
    pub max_attendees: usize,
    pub max_attachments: usize,
    pub max_recurring_instances: usize,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub filter_type: FilterType,
    pub window_size: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub filter_type: FilterType,
    pub cutoff: UtcDateTime,
    pub max_events: usize,
    pub max_recurring_instances: usize,
}

/// One half-open UTC interval with the counts actually sent for this instance.
#[derive(Clone, Copy)]
pub struct Occurrence {
    pub start: UtcDateTime,
    pub end: UtcDateTime,
    pub attendees: usize,
    pub attachments: usize,
}

/// Only finite, materialized occurrences can be admitted. Include inherited
/// attendees and attachments on each repeat, with overrides already applied.
#[derive(Clone, Copy)]
pub enum Event<'a> {
    Single(Occurrence),
    Series(&'a [Occurrence]),
}

/// Fixed reasons carry no enrollment, event or attendee data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    InvalidFilter,
    InvalidWindowSize,
    InvalidSpan,
    OutsideWindow,
    InvalidRecurrence,
    TooManyRecurringInstances,
    TooManyEvents,
    TooManyAttendees,
    TooManyAttachments,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_admitted: UtcDateTime,
}

fn epoch() -> Result<UtcDateTime, Denial> {
    UtcDateTime::new(1970, 1, 1, 0).map_err(|_| Denial::InvalidClock)
}

// MS-ASCMD Calendar permits All and the finite FilterType codes 4 through 7.
fn finite_calendar_filter(filter: FilterType) -> bool {
    matches!(
        filter,
        FilterType::TwoWeeks
            | FilterType::OneMonth
            | FilterType::ThreeMonths
            | FilterType::SixMonths
    )
}

impl Guard {
    /// Bind to the authenticated tenant, owner, canonical device and generation.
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

    /// Reuse for every continuation. A window alone never authorizes delivery.
    pub fn window(
        &mut self,
        device: Device,
        policy: Policy,
        request: Request,
        now: UtcDateTime,
    ) -> Result<Window, Denial> {
        // Foreign evidence cannot disclose or latch another enrollment's stop.
        if device.binding != self.binding || policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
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
            // An otherwise valid clock rollback cannot undo a terminal stop.
            // Keep the admission clock unchanged even on a new wipe.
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
        if !finite_calendar_filter(policy.max_filter)
            || !(1..=MAX_WINDOW_SIZE).contains(&policy.max_events)
            || policy.max_attendees > MAX_ATTENDEES
            || policy.max_attachments > MAX_ATTACHMENTS
            || policy.max_recurring_instances > MAX_RECURRING_INSTANCES
        {
            return Err(Denial::InvalidPolicy);
        }
        if request.window_size == 0 {
            return Err(Denial::InvalidWindowSize);
        }
        let filter_type = match request.filter_type {
            FilterType::All => policy.max_filter,
            filter if !finite_calendar_filter(filter) => return Err(Denial::InvalidFilter),
            filter if filter as u8 > policy.max_filter as u8 => policy.max_filter,
            filter => filter,
        };
        let cutoff = filter_type
            .cutoff(now)
            .ok_or(Denial::InvalidFilter)?
            .max(epoch()?);
        let max_events = usize::try_from(request.window_size.min(policy.max_events))
            .map_err(|_| Denial::InvalidWindowSize)?;
        Ok(Window {
            filter_type,
            cutoff,
            max_events,
            max_recurring_instances: policy.max_recurring_instances.min(max_events),
        })
    }

    /// Reject the whole response on any violation. Never truncate a series
    /// or advance a cursor past an unsent event.
    pub fn admit(
        &mut self,
        device: Device,
        policy: Policy,
        request: Request,
        now: UtcDateTime,
        events: &[Event<'_>],
    ) -> Result<(), Denial> {
        let window = self.window(device, policy, request, now)?;
        if events.len() > window.max_events {
            return Err(Denial::TooManyEvents);
        }
        let floor = epoch()?;
        let mut remaining = window.max_events;
        let mut recurring = window.max_recurring_instances;
        let mut attendees = policy.max_attendees;
        let mut attachments = policy.max_attachments;
        for event in events {
            let instances = match event {
                Event::Single(instance) => std::slice::from_ref(instance),
                Event::Series([]) => return Err(Denial::InvalidRecurrence),
                Event::Series(series) => {
                    recurring = recurring
                        .checked_sub(series.len())
                        .ok_or(Denial::TooManyRecurringInstances)?;
                    *series
                }
            };
            remaining = remaining
                .checked_sub(instances.len())
                .ok_or(Denial::TooManyEvents)?;
            for instance in instances {
                if instance.start < floor || instance.end <= instance.start {
                    return Err(Denial::InvalidSpan);
                }
                // Ongoing events overlap the lookback even if they began earlier.
                if instance.end <= window.cutoff {
                    return Err(Denial::OutsideWindow);
                }
                attendees = attendees
                    .checked_sub(instance.attendees)
                    .ok_or(Denial::TooManyAttendees)?;
                attachments = attachments
                    .checked_sub(instance.attachments)
                    .ok_or(Denial::TooManyAttachments)?;
            }
        }
        self.last_admitted = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_filter: FilterType::OneMonth,
        max_events: 4,
        max_attendees: 8,
        max_attachments: 4,
        max_recurring_instances: 3,
    };
    const REQUEST: Request = Request {
        filter_type: FilterType::All,
        window_size: u32::MAX,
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

    fn utc(year: u16, month: u8, day: u8) -> UtcDateTime {
        UtcDateTime::new(year, month, day, 123).unwrap()
    }

    fn now() -> UtcDateTime {
        utc(2024, 3, 31)
    }

    fn occurrence() -> Occurrence {
        Occurrence {
            start: now(),
            end: utc(2024, 4, 1),
            attendees: 2,
            attachments: 1,
        }
    }

    #[test]
    fn foreign_evidence_cannot_latch_a_wipe_or_bind_a_policy() {
        let (mut guard, device) = fixture();
        for tenant_id in [0, -1] {
            assert!(matches!(
                Guard::new(binding(tenant_id, 2, 3, 4)),
                Err(Denial::BindingMismatch)
            ));
        }
        for other in [
            binding(2, 2, 3, 4),
            binding(1, 3, 3, 4),
            binding(1, 2, 4, 4),
            binding(1, 2, 3, 5),
        ] {
            let foreign = Device {
                binding: other,
                remote_wipe: RemoteWipe::Pending,
                ..device
            };
            assert_eq!(
                guard.admit(foreign, POLICY, REQUEST, now(), &[]),
                Err(Denial::BindingMismatch)
            );
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.admit(device, foreign, REQUEST, now(), &[]),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(guard.admit(device, POLICY, REQUEST, now(), &[]), Ok(()));
    }

    #[test]
    fn terminal_stops_preempt_bad_limits_and_survive_stale_allowed_evidence() {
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
            assert!(guard.window(device, POLICY, REQUEST, now()).is_ok());
            let stopped = Device {
                state: Some(state),
                remote_wipe,
                ..device
            };
            let invalid = Policy {
                max_events: 0,
                ..POLICY
            };
            assert_eq!(
                guard.admit(stopped, invalid, REQUEST, now(), &[]),
                Err(reason)
            );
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
    fn only_live_allowed_evidence_admits_even_an_empty_page() {
        let (mut guard, device) = fixture();
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            assert_eq!(
                guard.admit(Device { state, ..device }, POLICY, REQUEST, now(), &[]),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert_eq!(guard.admit(device, POLICY, REQUEST, now(), &[]), Ok(()));
    }

    #[test]
    fn calendar_filters_preserve_narrower_windows_and_clamp_at_month_end() {
        let (mut guard, device) = fixture();
        for filter_type in [
            FilterType::All,
            FilterType::OneMonth,
            FilterType::ThreeMonths,
            FilterType::SixMonths,
        ] {
            let request = Request {
                filter_type,
                ..REQUEST
            };
            assert_eq!(
                guard.window(device, POLICY, request, now()),
                Ok(Window {
                    filter_type: FilterType::OneMonth,
                    cutoff: utc(2024, 2, 29),
                    max_events: 4,
                    max_recurring_instances: 3,
                })
            );
        }
        let request = Request {
            filter_type: FilterType::TwoWeeks,
            window_size: 1,
        };
        assert_eq!(
            guard.window(device, POLICY, request, now()),
            Ok(Window {
                filter_type: FilterType::TwoWeeks,
                cutoff: utc(2024, 3, 17),
                max_events: 1,
                max_recurring_instances: 1,
            })
        );
        for filter_type in [
            FilterType::OneDay,
            FilterType::ThreeDays,
            FilterType::OneWeek,
        ] {
            let request = Request {
                filter_type,
                ..REQUEST
            };
            assert_eq!(
                guard.window(device, POLICY, request, now()),
                Err(Denial::InvalidFilter)
            );
        }
        let zero = Request {
            window_size: 0,
            ..REQUEST
        };
        assert_eq!(
            guard.window(device, POLICY, zero, now()),
            Err(Denial::InvalidWindowSize)
        );
    }

    #[test]
    fn invalid_policy_fails_before_empty_success() {
        let (mut guard, device) = fixture();
        for policy in [
            Policy {
                max_filter: FilterType::All,
                ..POLICY
            },
            Policy {
                max_filter: FilterType::OneDay,
                ..POLICY
            },
            Policy {
                max_events: 0,
                ..POLICY
            },
            Policy {
                max_events: MAX_WINDOW_SIZE + 1,
                ..POLICY
            },
            Policy {
                max_attendees: MAX_ATTENDEES + 1,
                ..POLICY
            },
            Policy {
                max_attachments: MAX_ATTACHMENTS + 1,
                ..POLICY
            },
            Policy {
                max_recurring_instances: MAX_RECURRING_INSTANCES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(device, policy, REQUEST, now(), &[]),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn pre_epoch_and_regressing_clocks_cannot_admit_a_page() {
        let (mut guard, device) = fixture();
        let before = utc(1969, 12, 31);
        let stopped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..device
        };
        assert_eq!(
            guard.window(stopped, POLICY, REQUEST, before),
            Err(Denial::WipeFenced)
        );
        assert_eq!(
            guard.window(device, POLICY, REQUEST, before),
            Err(Denial::InvalidClock)
        );
        let first = epoch().unwrap();
        assert_eq!(
            guard.window(device, POLICY, REQUEST, first).unwrap().cutoff,
            first
        );
        assert_eq!(guard.admit(device, POLICY, REQUEST, now(), &[]), Ok(()));
        assert_eq!(
            guard.admit(device, POLICY, REQUEST, first, &[]),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn a_wipe_during_clock_rollback_still_fences_later_delivery() {
        let (mut guard, device) = fixture();
        assert_eq!(guard.admit(device, POLICY, REQUEST, now(), &[]), Ok(()));
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..device
        };
        assert_eq!(
            guard.window(wipe, POLICY, REQUEST, utc(2024, 3, 30)),
            Err(Denial::WipeFenced)
        );
        assert_eq!(
            guard.admit(device, POLICY, REQUEST, now(), &[]),
            Err(Denial::WipeFenced)
        );
    }

    #[test]
    fn every_instance_must_have_a_positive_span_overlapping_the_cutoff() {
        let (mut guard, device) = fixture();
        for (start, end, reason) in [
            (utc(1969, 12, 31), now(), Denial::InvalidSpan),
            (now(), now(), Denial::InvalidSpan),
            (now(), utc(2024, 3, 30), Denial::InvalidSpan),
            (utc(2024, 2, 28), utc(2024, 2, 29), Denial::OutsideWindow),
        ] {
            let series = [
                occurrence(),
                Occurrence {
                    start,
                    end,
                    ..occurrence()
                },
            ];
            assert_eq!(
                guard.admit(device, POLICY, REQUEST, now(), &[Event::Series(&series)]),
                Err(reason)
            );
        }
        let ongoing = Occurrence {
            start: utc(2024, 2, 28),
            end: utc(2024, 3, 1),
            ..occurrence()
        };
        assert_eq!(
            guard.admit(device, POLICY, REQUEST, now(), &[Event::Single(ongoing)]),
            Ok(())
        );
    }

    #[test]
    fn recurrence_and_event_limits_apply_across_the_entire_page() {
        let (mut guard, device) = fixture();
        let pair = [occurrence(); 2];
        let single = Event::Single(occurrence());
        let series = Event::Series(&pair);
        let last = [occurrence()];
        let page = [series, Event::Series(&last), single];
        assert_eq!(guard.admit(device, POLICY, REQUEST, now(), &page), Ok(()));
        let smaller = Request {
            window_size: 3,
            ..REQUEST
        };
        assert_eq!(
            guard.admit(device, POLICY, smaller, now(), &page),
            Err(Denial::TooManyEvents)
        );
        for (events, reason) in [
            (&[single; 5][..], Denial::TooManyEvents),
            (&[Event::Series(&[])][..], Denial::InvalidRecurrence),
            (&[series, series][..], Denial::TooManyRecurringInstances),
        ] {
            assert_eq!(
                guard.admit(device, POLICY, REQUEST, now(), events),
                Err(reason)
            );
        }
    }

    #[test]
    fn fan_out_counts_duplicates_and_rejects_overflow_without_partial_admission() {
        let (mut guard, device) = fixture();
        let series = [occurrence(); 3];
        for (attendees, attachments, reason) in [
            (3, 1, Denial::TooManyAttendees),
            (2, 2, Denial::TooManyAttachments),
            (usize::MAX, 0, Denial::TooManyAttendees),
            (0, usize::MAX, Denial::TooManyAttachments),
        ] {
            let last = Occurrence {
                attendees,
                attachments,
                ..occurrence()
            };
            let page = [Event::Series(&series), Event::Single(last)];
            assert_eq!(
                guard.admit(device, POLICY, REQUEST, now(), &page),
                Err(reason)
            );
        }
        assert_eq!(
            guard.admit(device, POLICY, REQUEST, epoch().unwrap(), &[]),
            Ok(())
        );
    }
}
