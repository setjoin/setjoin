//! Content-free, one-shot wake-ups for MAPI ICS and EAS Direct Push.
//!
//! Serialize the dispatcher with committed session changes. Arm only authorized
//! waits and enqueue only committed changes matching their subscriptions. The
//! host still owns folder authorization, ICS checkpoints and Ping completion.
//! Rebuild from live authority after restart. All times are nondecreasing UTC
//! Unix seconds supplied by the host.

use crate::eas_ping::{MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS};
use std::collections::BTreeMap;
use std::fmt;

/// Includes inactive devices whose session history still protects against replay.
pub const MAX_DEVICES: usize = 4096;
const MAX_RETRY_SECONDS: i64 = 60;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Protocol {
    MapiIcs,
    EasDirectPush,
}

/// Server-assigned identities. A physical device can have independent waits
/// for different protocols, actors and mailboxes.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Device {
    pub tenant_id: i64,
    pub actor_id: i64,
    pub mailbox_id: i64,
    pub device_id: i64,
    pub protocol: Protocol,
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Device([redacted])")
    }
}

/// Advance the generation on session replacement, reauthorization or reenrollment.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Session {
    pub device: Device,
    pub generation: u64,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([redacted])")
    }
}

impl Session {
    fn validate(self) -> Result<(), Error> {
        let device = self.device;
        if device.tenant_id <= 0
            || device.actor_id <= 0
            || device.mailbox_id <= 0
            || device.device_id <= 0
            || self.generation == 0
        {
            return Err(Error::InvalidSession);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidCapacity,
    InvalidSession,
    InvalidHeartbeat,
    InvalidTime,
    QueueFull,
    DeviceLimit,
    StaleSession,
    Revoked,
    AlreadyWaiting,
    NotWaiting,
    HeartbeatElapsed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enqueued {
    Changed,
    Coalesced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wakeup {
    Changed,
    Heartbeat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Delivered,
    Retry,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dispatch {
    Delivered(Wakeup),
    RetryAt(i64),
    Expired,
    Suppressed,
}

struct Fence {
    generation: u64,
    revoked: bool,
}

struct Wait {
    session: Session,
    deadline: i64,
    change_due: Option<i64>,
    retry_seconds: i64,
}

impl Wait {
    fn due(&self) -> i64 {
        self.change_due.unwrap_or(self.deadline)
    }
}

pub struct Dispatcher {
    capacity: usize,
    waits: Vec<Wait>,
    // Never evict a revocation to make room for a new device.
    fences: BTreeMap<Device, Fence>,
    last_utc: i64,
}

impl Dispatcher {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if !(1..=MAX_DEVICES).contains(&capacity) {
            return Err(Error::InvalidCapacity);
        }
        Ok(Self {
            capacity,
            waits: Vec::with_capacity(capacity),
            fences: BTreeMap::new(),
            last_utc: 0,
        })
    }

    fn check_time(&self, now_utc: i64) -> Result<(), Error> {
        if now_utc < self.last_utc {
            return Err(Error::InvalidTime);
        }
        Ok(())
    }

    fn check_session(&self, session: Session) -> Result<(), Error> {
        session.validate()?;
        if let Some(fence) = self.fences.get(&session.device) {
            if session.generation < fence.generation {
                return Err(Error::StaleSession);
            }
            if session.generation == fence.generation && fence.revoked {
                return Err(Error::Revoked);
            }
        }
        Ok(())
    }

    fn replace(&mut self, session: Session, revoked: bool) -> Result<(), Error> {
        if self.fences.len() >= MAX_DEVICES && !self.fences.contains_key(&session.device) {
            return Err(Error::DeviceLimit);
        }
        self.fences.insert(
            session.device,
            Fence {
                generation: session.generation,
                revoked,
            },
        );
        self.waits
            .retain(|wait| wait.session.device != session.device);
        Ok(())
    }

    /// Reserve one queue slot, including the heartbeat. Use the Ping bounds as
    /// local scheduling limits for both protocols. Return the absolute deadline.
    /// Only a newer session can replace an outstanding wait.
    pub fn arm(
        &mut self,
        session: Session,
        heartbeat_seconds: u32,
        now_utc: i64,
    ) -> Result<i64, Error> {
        self.check_session(session)?;
        if !(MIN_HEARTBEAT_SECONDS..=MAX_HEARTBEAT_SECONDS).contains(&heartbeat_seconds) {
            return Err(Error::InvalidHeartbeat);
        }
        let deadline = now_utc
            .checked_add(i64::from(heartbeat_seconds))
            .ok_or(Error::InvalidTime)?;
        self.check_time(now_utc)?;
        if let Some(wait) = self
            .waits
            .iter()
            .find(|w| w.session.device == session.device)
        {
            if wait.session == session {
                return Err(Error::AlreadyWaiting);
            }
        } else if self.waits.len() >= self.capacity {
            return Err(Error::QueueFull);
        }
        self.replace(session, false)?;
        self.last_utc = now_utc;
        self.waits.push(Wait {
            session,
            deadline,
            change_due: None,
            retry_seconds: 1,
        });
        Ok(deadline)
    }

    /// A revocation preempts changes and retries even at capacity or with a
    /// broken clock. Remember it even if the session has yet to arm a wait.
    pub fn revoke(&mut self, session: Session) -> Result<(), Error> {
        match self.check_session(session) {
            Err(Error::Revoked) => Ok(()),
            Err(err) => Err(err),
            Ok(()) => self.replace(session, true),
        }
    }

    /// Repeated hints never postpone delivery or bypass a retry delay.
    pub fn enqueue(&mut self, session: Session, now_utc: i64) -> Result<Enqueued, Error> {
        self.check_session(session)?;
        self.check_time(now_utc)?;
        let wait = self
            .waits
            .iter_mut()
            .find(|w| w.session == session)
            .ok_or(Error::NotWaiting)?;
        // Only an event for the active session can advance its clock. Once
        // the deadline is observed, an earlier hint cannot reopen the wait.
        self.last_utc = now_utc;
        if now_utc >= wait.deadline {
            return Err(Error::HeartbeatElapsed);
        }
        if wait.change_due.is_some() {
            return Ok(Enqueued::Coalesced);
        }
        wait.change_due = Some(now_utc);
        Ok(Enqueued::Changed)
    }

    pub fn next_due_utc(&self) -> Option<i64> {
        self.waits.iter().map(Wait::due).min()
    }

    /// Dispatch one ready wait, earliest deadline or hint first, then arm order.
    /// Resolve fresh authority and deliver under the same host serialization.
    /// Missing or mismatched evidence closes the queued session. Retry delays
    /// double from one second to one minute. At the deadline only a heartbeat
    /// may be delivered, and its failure ends the wait.
    pub fn dispatch_next(
        &mut self,
        now_utc: i64,
        live: impl FnOnce(Device) -> Option<Session>,
        send: impl FnOnce(Session, Wakeup) -> Delivery,
    ) -> Result<Option<Dispatch>, Error> {
        self.check_time(now_utc)?;
        self.last_utc = now_utc;
        let Some((index, wait)) = self
            .waits
            .iter_mut()
            .enumerate()
            .filter(|(_, wait)| wait.due() <= now_utc)
            .min_by_key(|(_, wait)| wait.due())
        else {
            return Ok(None);
        };
        let session = wait.session;
        let wakeup = if now_utc >= wait.deadline {
            Wakeup::Heartbeat
        } else {
            Wakeup::Changed
        };
        let current = live(session.device);
        let delivery = if current == Some(session) {
            send(session, wakeup)
        } else {
            Delivery::Revoked
        };
        let result = match delivery {
            Delivery::Revoked => {
                // A replacement can skip generations between delivery attempts.
                let mut revoked = session;
                if let Some(newer) = current
                    .filter(|s| s.device == session.device && s.generation > session.generation)
                {
                    revoked.generation = newer.generation - 1;
                }
                self.revoke(revoked)?;
                Dispatch::Suppressed
            }
            Delivery::Retry if wakeup == Wakeup::Changed => {
                // Limit the interval before adding, including near i64::MAX.
                let remaining = wait
                    .deadline
                    .checked_sub(now_utc)
                    .ok_or(Error::InvalidTime)?;
                let due = now_utc
                    .checked_add(wait.retry_seconds.min(remaining))
                    .ok_or(Error::InvalidTime)?;
                wait.change_due = Some(due);
                wait.retry_seconds = (wait.retry_seconds * 2).min(MAX_RETRY_SECONDS);
                Dispatch::RetryAt(due)
            }
            Delivery::Delivered | Delivery::Retry => {
                self.waits.remove(index);
                if delivery == Delivery::Delivered {
                    Dispatch::Delivered(wakeup)
                } else {
                    Dispatch::Expired
                }
            }
        };
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EAS: Session = Session {
        device: Device {
            tenant_id: 11,
            actor_id: 22,
            mailbox_id: 33,
            device_id: 44,
            protocol: Protocol::EasDirectPush,
        },
        generation: 5,
    };
    const MAPI: Session = Session {
        device: Device {
            protocol: Protocol::MapiIcs,
            ..EAS.device
        },
        ..EAS
    };
    const NEW: Session = Session {
        generation: 6,
        ..EAS
    };

    fn dispatch(
        queue: &mut Dispatcher,
        now: i64,
        expected: Session,
        outcome: Delivery,
    ) -> Result<Option<Dispatch>, Error> {
        queue.dispatch_next(
            now,
            |device| {
                assert_eq!(device, expected.device);
                Some(expected)
            },
            |session, _| {
                assert_eq!(session, expected);
                outcome
            },
        )
    }

    #[test]
    fn one_shot_waits_include_both_heartbeat_boundaries() -> Result<(), Error> {
        let mut queue = Dispatcher::new(2)?;
        assert_eq!(queue.next_due_utc(), None);
        assert_eq!(queue.arm(EAS, 60, 0)?, 60);
        assert_eq!(queue.arm(MAPI, 3540, 0)?, 3540);
        assert_eq!(queue.arm(EAS, 3540, 59), Err(Error::AlreadyWaiting));
        assert_eq!(queue.next_due_utc(), Some(60));
        assert_eq!(dispatch(&mut queue, 59, EAS, Delivery::Delivered)?, None);
        assert_eq!(queue.enqueue(EAS, 60), Err(Error::HeartbeatElapsed));
        assert_eq!(queue.enqueue(EAS, 59), Err(Error::InvalidTime));
        assert_eq!(
            dispatch(&mut queue, 60, EAS, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Heartbeat))
        );
        assert_eq!(queue.enqueue(EAS, 61), Err(Error::NotWaiting));
        assert_eq!(queue.next_due_utc(), Some(3540));
        assert_eq!(
            dispatch(&mut queue, 3541, MAPI, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Heartbeat))
        );
        assert_eq!(queue.next_due_utc(), None);
        Ok(())
    }

    #[test]
    fn full_queue_coalesces_in_place_and_frees_slots_on_delivery() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        assert_eq!(queue.enqueue(MAPI, 1), Err(Error::NotWaiting));
        queue.arm(MAPI, 120, 1)?;
        assert_eq!(queue.enqueue(MAPI, 2)?, Enqueued::Changed);
        for now in 2..=10 {
            assert_eq!(queue.enqueue(MAPI, now)?, Enqueued::Coalesced);
        }
        assert_eq!(queue.arm(EAS, 60, 10), Err(Error::QueueFull));
        assert_eq!(queue.next_due_utc(), Some(2));
        assert_eq!(
            dispatch(&mut queue, 10, MAPI, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Changed))
        );
        assert_eq!(queue.arm(EAS, 60, 10)?, 70);
        assert_eq!(queue.next_due_utc(), Some(70));
        Ok(())
    }

    #[test]
    fn earliest_due_then_arm_order_is_reproducible() -> Result<(), Error> {
        let other = Session {
            device: Device {
                device_id: 45,
                ..EAS.device
            },
            ..EAS
        };
        for _ in 0..3 {
            let mut queue = Dispatcher::new(3)?;
            for session in [other, MAPI, EAS] {
                queue.arm(session, 60, 0)?;
            }
            queue.enqueue(EAS, 2)?;
            queue.enqueue(MAPI, 3)?;
            queue.enqueue(other, 3)?;
            for session in [EAS, other, MAPI] {
                assert_eq!(
                    dispatch(&mut queue, 4, session, Delivery::Delivered)?,
                    Some(Dispatch::Delivered(Wakeup::Changed))
                );
            }
            assert_eq!(queue.next_due_utc(), None);
        }
        Ok(())
    }

    #[test]
    fn exponential_backoff_is_capped_and_resets_after_success() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        queue.arm(EAS, 600, 0)?;
        queue.enqueue(EAS, 1)?;
        let mut now = 1;
        for delay in [1, 2, 4, 8, 16, 32, 60, 60] {
            let due = now + delay;
            assert_eq!(
                dispatch(&mut queue, now, EAS, Delivery::Retry)?,
                Some(Dispatch::RetryAt(due))
            );
            assert_eq!(queue.enqueue(EAS, due - 1)?, Enqueued::Coalesced);
            assert_eq!(queue.next_due_utc(), Some(due));
            assert_eq!(
                dispatch(&mut queue, due - 1, EAS, Delivery::Delivered)?,
                None
            );
            now = due;
        }
        assert_eq!(
            dispatch(&mut queue, now, EAS, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Changed))
        );
        queue.arm(EAS, 60, now)?;
        queue.enqueue(EAS, now)?;
        assert_eq!(
            dispatch(&mut queue, now, EAS, Delivery::Retry)?,
            Some(Dispatch::RetryAt(now + 1))
        );
        Ok(())
    }

    #[test]
    fn retry_never_outlives_deadline_or_overflows() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        let end = i64::MAX;
        queue.arm(MAPI, 60, end - 60)?;
        queue.enqueue(MAPI, end - 2)?;
        assert_eq!(
            dispatch(&mut queue, end - 2, MAPI, Delivery::Retry)?,
            Some(Dispatch::RetryAt(end - 1))
        );
        assert_eq!(
            dispatch(&mut queue, end - 1, MAPI, Delivery::Retry)?,
            Some(Dispatch::RetryAt(end))
        );
        assert_eq!(queue.enqueue(MAPI, end - 1)?, Enqueued::Coalesced);
        assert_eq!(
            queue.dispatch_next(
                end,
                |_| Some(MAPI),
                |_, wakeup| {
                    assert_eq!(wakeup, Wakeup::Heartbeat);
                    Delivery::Retry
                }
            )?,
            Some(Dispatch::Expired)
        );
        assert_eq!(queue.next_due_utc(), None);
        Ok(())
    }

    #[test]
    fn revocation_preempts_backoff_without_disturbing_another_protocol() -> Result<(), Error> {
        let mut queue = Dispatcher::new(2)?;
        queue.arm(EAS, 60, 0)?;
        queue.arm(MAPI, 60, 0)?;
        queue.enqueue(EAS, 1)?;
        queue.enqueue(MAPI, 1)?;
        assert_eq!(
            dispatch(&mut queue, 1, EAS, Delivery::Retry)?,
            Some(Dispatch::RetryAt(2))
        );
        queue.revoke(EAS)?;
        queue.revoke(EAS)?;
        assert_eq!(queue.enqueue(EAS, 1), Err(Error::Revoked));
        assert_eq!(queue.arm(EAS, 60, 1), Err(Error::Revoked));
        assert_eq!(
            dispatch(&mut queue, 1, MAPI, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Changed))
        );
        assert_eq!(dispatch(&mut queue, 60, EAS, Delivery::Delivered)?, None);
        queue.arm(NEW, 60, 60)?;
        assert_eq!(queue.revoke(EAS), Err(Error::StaleSession));
        assert_eq!(queue.enqueue(EAS, 60), Err(Error::StaleSession));
        assert_eq!(queue.next_due_utc(), Some(120));
        Ok(())
    }

    #[test]
    fn newer_revocation_cancels_pending_work_and_blocks_older_sessions() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        queue.arm(EAS, 60, 0)?;
        queue.enqueue(EAS, 1)?;
        queue.revoke(NEW)?;
        assert_eq!(queue.next_due_utc(), None);
        assert_eq!(queue.arm(EAS, 60, 2), Err(Error::StaleSession));
        assert_eq!(queue.arm(NEW, 60, 2), Err(Error::Revoked));
        assert_eq!(queue.arm(MAPI, 60, 2)?, 62);
        Ok(())
    }

    #[test]
    fn replacement_discards_pending_changes_and_denial_fences_replay() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        queue.arm(EAS, 60, 0)?;
        queue.enqueue(EAS, 1)?;
        assert_eq!(queue.enqueue(NEW, 1), Err(Error::NotWaiting));
        queue.arm(NEW, 60, 2)?;
        assert_eq!(queue.next_due_utc(), Some(62));
        assert_eq!(queue.arm(EAS, 60, 2), Err(Error::StaleSession));
        assert_eq!(
            dispatch(&mut queue, 62, NEW, Delivery::Revoked)?,
            Some(Dispatch::Suppressed)
        );
        assert_eq!(queue.next_due_utc(), None);
        assert_eq!(queue.arm(NEW, 60, 62), Err(Error::Revoked));
        Ok(())
    }

    #[test]
    fn retry_fences_skipped_generations_only_for_the_same_device() -> Result<(), Error> {
        for session in [EAS, MAPI] {
            let current = Session {
                generation: NEW.generation + 1,
                ..session
            };
            let mut queue = Dispatcher::new(1)?;
            queue.arm(EAS, 60, 0)?;
            queue.enqueue(EAS, 1)?;
            assert_eq!(
                dispatch(&mut queue, 1, EAS, Delivery::Retry)?,
                Some(Dispatch::RetryAt(2))
            );
            let mut sent = false;
            assert_eq!(
                queue.dispatch_next(
                    2,
                    |_| Some(current),
                    |_, _| {
                        sent = true;
                        Delivery::Delivered
                    }
                )?,
                Some(Dispatch::Suppressed)
            );
            assert!(!sent);
            assert_eq!(queue.next_due_utc(), None);
            if session == EAS {
                assert_eq!(queue.arm(NEW, 60, 2), Err(Error::Revoked));
                assert_eq!(queue.arm(current, 60, 2)?, 62);
            } else {
                assert_eq!(queue.arm(NEW, 60, 2)?, 62);
            }
        }
        Ok(())
    }

    #[test]
    fn missing_or_foreign_evidence_never_reaches_sender() -> Result<(), Error> {
        let device = EAS.device;
        for live in [
            None,
            Some(NEW),
            Some(MAPI),
            Some(Session {
                device: Device {
                    tenant_id: 1,
                    ..device
                },
                ..EAS
            }),
            Some(Session {
                device: Device {
                    actor_id: 1,
                    ..device
                },
                ..EAS
            }),
            Some(Session {
                device: Device {
                    mailbox_id: 1,
                    ..device
                },
                ..EAS
            }),
            Some(Session {
                device: Device {
                    device_id: 1,
                    ..device
                },
                ..EAS
            }),
        ] {
            let mut queue = Dispatcher::new(1)?;
            queue.arm(EAS, 60, 0)?;
            queue.enqueue(EAS, 1)?;
            let mut sent = false;
            let result = queue.dispatch_next(
                1,
                |_| live,
                |_, _| {
                    sent = true;
                    Delivery::Delivered
                },
            )?;
            assert!(!sent);
            assert_eq!(result, Some(Dispatch::Suppressed));
            assert_eq!(queue.arm(EAS, 60, 2), Err(Error::Revoked));
            assert_eq!(queue.next_due_utc(), None);
        }
        Ok(())
    }

    #[test]
    fn device_history_is_bounded_and_never_evicts_revocations() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        for id in 1..=MAX_DEVICES {
            let device_id = i64::try_from(id).map_err(|_| Error::InvalidSession)?;
            queue.revoke(Session {
                device: Device {
                    device_id,
                    ..EAS.device
                },
                ..EAS
            })?;
        }
        assert_eq!(queue.arm(MAPI, 60, 0), Err(Error::DeviceLimit));
        assert_eq!(queue.revoke(MAPI), Err(Error::DeviceLimit));
        assert_eq!(queue.arm(EAS, 60, 0), Err(Error::Revoked));
        queue.arm(NEW, 60, 0)?;
        queue.enqueue(NEW, 1)?;
        queue.revoke(NEW)?;
        assert_eq!(queue.next_due_utc(), None);
        Ok(())
    }

    #[test]
    fn invalid_capacity_identity_and_heartbeat_are_rejected() -> Result<(), Error> {
        for capacity in [0, MAX_DEVICES + 1, usize::MAX] {
            assert_eq!(
                Dispatcher::new(capacity).err(),
                Some(Error::InvalidCapacity)
            );
        }
        let mut queue = Dispatcher::new(MAX_DEVICES)?;
        let device = EAS.device;
        for bad in [
            Session {
                generation: 0,
                ..EAS
            },
            Session {
                device: Device {
                    tenant_id: 0,
                    ..device
                },
                ..EAS
            },
            Session {
                device: Device {
                    actor_id: -1,
                    ..device
                },
                ..EAS
            },
            Session {
                device: Device {
                    mailbox_id: 0,
                    ..device
                },
                ..EAS
            },
            Session {
                device: Device {
                    device_id: -1,
                    ..device
                },
                ..EAS
            },
        ] {
            assert_eq!(queue.arm(bad, 60, 0), Err(Error::InvalidSession));
            assert_eq!(queue.enqueue(bad, 0), Err(Error::InvalidSession));
            assert_eq!(queue.revoke(bad), Err(Error::InvalidSession));
        }
        for seconds in [0, 59, 3541, u32::MAX] {
            assert_eq!(queue.arm(EAS, seconds, 0), Err(Error::InvalidHeartbeat));
        }
        assert_eq!(queue.next_due_utc(), None);
        assert_eq!(
            format!("{device:?} {EAS:?}"),
            "Device([redacted]) Session([redacted])"
        );
        Ok(())
    }

    #[test]
    fn bad_clock_cannot_reset_or_dispatch_a_wait() -> Result<(), Error> {
        let mut queue = Dispatcher::new(1)?;
        assert_eq!(queue.arm(EAS, 60, -1), Err(Error::InvalidTime));
        assert_eq!(queue.arm(EAS, 60, i64::MAX - 59), Err(Error::InvalidTime));
        queue.arm(EAS, 60, 10)?;
        assert_eq!(queue.enqueue(MAPI, i64::MAX), Err(Error::NotWaiting));
        assert_eq!(queue.enqueue(NEW, i64::MAX), Err(Error::NotWaiting));
        assert_eq!(queue.arm(MAPI, 60, 100), Err(Error::QueueFull));
        assert_eq!(queue.arm(EAS, 60, 100), Err(Error::AlreadyWaiting));
        assert_eq!(queue.enqueue(EAS, 9), Err(Error::InvalidTime));
        assert_eq!(queue.next_due_utc(), Some(70));
        queue.enqueue(EAS, 11)?;
        assert_eq!(queue.arm(NEW, 60, 10), Err(Error::InvalidTime));
        assert_eq!(
            dispatch(&mut queue, 10, EAS, Delivery::Delivered),
            Err(Error::InvalidTime)
        );
        assert_eq!(queue.next_due_utc(), Some(11));
        queue.revoke(EAS)?;
        assert_eq!(queue.next_due_utc(), None);
        Ok(())
    }
}
