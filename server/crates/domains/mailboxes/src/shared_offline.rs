//! Stage A (#1015). One in-memory guard per shared message part. Supply the
//! authenticated scope, trusted Unix seconds and current cache inventory on
//! every use. Process reconnect before displaying anything from the cache.
//! Never restore authority from a mount, cached data or a queued operation.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, MailboxId, MessageId};
use std::num::NonZeroU64;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC second of year 9999.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Part {
    Metadata,
    Body,
    Attachment(NonZeroU64),
}

/// Pin the local object to its authenticated owner and delegation generation.
/// Rotate the generation on revocation, reissue or content replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor_id: ActorId,
    pub device_id: NonZeroU64,
    pub mailbox_id: MailboxId,
    pub message_id: MessageId,
    pub part: Part,
    pub generation: NonZeroU64,
}

/// Independent server approval. The maximum revocation delay counts from the
/// last successful online check, never from the last local open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OfflineGrant {
    pub scope: Scope,
    pub valid_from: i64,
    pub expires_at: i64,
    pub max_offline_seconds: u32,
}

/// Effective shared read and device policy for this exact part. Supply None
/// for an incomplete lookup. A read grant alone leaves the part online-only.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot {
    pub scope: Scope,
    pub checked_at: i64,
    pub read_until: i64,
    pub offline: Option<OfflineGrant>,
}

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Offline,
    Online(Option<Snapshot>),
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    OnlineOnly,
    ScopeMismatch,
    InvalidTime,
    Unverified,
    Revoked,
    Expired,
    ReconnectRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    /// Only this exact part is eligible, even when other parts are cached.
    pub scope: Scope,
    pub verified_at: i64,
    pub expires_at: i64,
    /// Exclusive deadline, clipped to both permissions' lifetimes.
    pub reconnect_by: i64,
    pub remaining_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingActions {
    HoldOffline,
    /// Require separate, live approval for each intent at handoff.
    Reauthorize,
    Block,
}

/// The host must hide denied content immediately and report residual copies
/// until inventory confirms their removal. No result authorizes submission.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub access: Result<Window, Denial>,
    pub local_copies: u32,
    pub pending: PendingActions,
}

impl Plan {
    pub fn can_display(&self) -> bool {
        self.access.is_ok() && self.local_copies != 0
    }

    pub fn purge_required(&self) -> bool {
        self.access.is_err() && self.local_copies != 0
    }
}

impl Snapshot {
    fn verify(self, scope: Scope, now: i64) -> Result<Window, Denial> {
        if self.scope != scope {
            return Err(Denial::ScopeMismatch);
        }
        if self.checked_at != now {
            return Err(Denial::Unverified);
        }
        let grant = self.offline.ok_or(Denial::OnlineOnly)?;
        if grant.scope != scope {
            return Err(Denial::ScopeMismatch);
        }
        if !(1..=now).contains(&grant.valid_from)
            || grant.expires_at <= grant.valid_from
            || grant.expires_at > MAX_TIME
            || !(1..=MAX_TIME).contains(&self.read_until)
            || grant.max_offline_seconds == 0
        {
            return Err(Denial::InvalidTime);
        }
        let expires_at = grant.expires_at.min(self.read_until);
        if now >= expires_at {
            return Err(Denial::Expired);
        }
        let reconnect_by = now
            .checked_add(i64::from(grant.max_offline_seconds))
            .ok_or(Denial::InvalidTime)?
            .min(expires_at);
        Ok(Window {
            scope,
            verified_at: now,
            expires_at,
            reconnect_by,
            remaining_seconds: reconnect_by.checked_sub(now).ok_or(Denial::InvalidTime)?,
        })
    }
}

/// A failed check closes this cache entry. Start a new guard only for a
/// freshly authorized copy after cleanup. A cold start has no offline rights.
pub struct Guard {
    scope: Scope,
    last_seen: i64,
    window: Result<Option<Window>, Denial>,
}

impl Guard {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            last_seen: 0,
            window: Ok(None),
        }
    }

    /// Apply to the pinned inventory only. Supply Online(None) immediately
    /// on reconnect if revalidation failed, even within the offline window.
    pub fn plan(&mut self, active: Scope, now: i64, local_copies: u32, event: Event) -> Plan {
        let access = self.check(active, now, event);
        self.window = access.map(Some);
        self.last_seen = now;
        let pending = match (access, event) {
            (Ok(_), Event::Offline) => PendingActions::HoldOffline,
            (Ok(_), Event::Online(_)) => PendingActions::Reauthorize,
            _ => PendingActions::Block,
        };
        Plan {
            access,
            local_copies,
            pending,
        }
    }

    fn check(&self, active: Scope, now: i64, event: Event) -> Result<Window, Denial> {
        if active.tenant_id <= 0 || active != self.scope {
            return Err(Denial::ScopeMismatch);
        }
        if !(1..=MAX_TIME).contains(&now) || now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        let previous = self.window?;
        if let Some(window) = previous {
            if now >= window.expires_at {
                return Err(Denial::Expired);
            }
            if now >= window.reconnect_by {
                return Err(Denial::ReconnectRequired);
            }
        }
        match event {
            Event::Online(snapshot) => snapshot.ok_or(Denial::Unverified)?.verify(active, now),
            Event::Offline => {
                let mut window = previous.ok_or(Denial::OnlineOnly)?;
                window.remaining_seconds = window
                    .reconnect_by
                    .checked_sub(now)
                    .ok_or(Denial::InvalidTime)?;
                Ok(window)
            }
            Event::Revoked => Err(Denial::Revoked),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::InvalidId;

    fn scope() -> Result<Scope, InvalidId> {
        Ok(Scope {
            tenant_id: 1,
            actor_id: ActorId::new(2)?,
            device_id: NonZeroU64::MIN,
            mailbox_id: MailboxId::new(3)?,
            message_id: MessageId::new(4)?,
            part: Part::Body,
            generation: NonZeroU64::MIN,
        })
    }

    fn grant(scope: Scope) -> OfflineGrant {
        OfflineGrant {
            scope,
            valid_from: 100,
            expires_at: 200,
            max_offline_seconds: 30,
        }
    }

    fn live(scope: Scope, checked_at: i64) -> Snapshot {
        Snapshot {
            scope,
            checked_at,
            read_until: 250,
            offline: Some(grant(scope)),
        }
    }

    fn admitted(scope: Scope) -> Guard {
        let mut guard = Guard::new(scope);
        let plan = guard.plan(scope, 100, 1, Event::Online(Some(live(scope, 100))));
        assert!(plan.can_display());
        assert!(!plan.purge_required());
        assert_eq!(plan.pending, PendingActions::Reauthorize);
        guard
    }

    fn denied(plan: Plan, reason: Denial) {
        assert_eq!(plan.access, Err(reason));
        assert!(!plan.can_display());
        assert_eq!(plan.pending, PendingActions::Block);
        assert_eq!(plan.purge_required(), plan.local_copies != 0);
    }

    #[test]
    fn cold_start_and_read_permission_alone_are_online_only() -> Result<(), InvalidId> {
        let s = scope()?;
        let mut read_only = live(s, 100);
        read_only.offline = None;
        for event in [Event::Offline, Event::Online(Some(read_only))] {
            let plan = Guard::new(s).plan(s, 100, 2, event);
            assert_eq!(plan.local_copies, 2);
            denied(plan, Denial::OnlineOnly);
        }
        Ok(())
    }

    #[test]
    fn offline_opens_do_not_slide_the_window_or_imply_a_download() -> Result<(), InvalidId> {
        let s = scope()?;
        let mut guard = admitted(s);
        let absent = guard.plan(s, 105, 0, Event::Offline);
        assert!(absent.access.is_ok());
        assert!(!absent.can_display());
        assert!(!absent.purge_required());

        let plan = guard.plan(s, 129, 2, Event::Offline);
        assert_eq!(
            plan.access,
            Ok(Window {
                scope: s,
                verified_at: 100,
                expires_at: 200,
                reconnect_by: 130,
                remaining_seconds: 1,
            })
        );
        assert_eq!(plan.local_copies, 2);
        assert!(plan.can_display());
        assert_eq!(plan.pending, PendingActions::HoldOffline);
        denied(
            guard.plan(s, 130, 2, Event::Offline),
            Denial::ReconnectRequired,
        );
        let residual = guard.plan(s, 131, 1, Event::Online(Some(live(s, 131))));
        assert_eq!(residual.local_copies, 1);
        assert!(residual.purge_required());
        denied(
            guard.plan(s, 132, 0, Event::Offline),
            Denial::ReconnectRequired,
        );
        Ok(())
    }

    #[test]
    fn either_expiry_clips_the_window_and_excludes_the_boundary() -> Result<(), InvalidId> {
        let s = scope()?;
        for (now, read_until, deadline) in [(100, 110, 110), (180, 250, 200)] {
            let mut check = live(s, now);
            check.read_until = read_until;
            let mut guard = Guard::new(s);
            let plan = guard.plan(s, now, 1, Event::Online(Some(check)));
            assert_eq!(plan.access.map(|w| w.reconnect_by), Ok(deadline));
            denied(guard.plan(s, deadline, 1, Event::Offline), Denial::Expired);
            denied(
                Guard::new(s).plan(
                    s,
                    deadline,
                    1,
                    Event::Online(Some(Snapshot {
                        checked_at: deadline,
                        ..check
                    })),
                ),
                Denial::Expired,
            );
        }
        Ok(())
    }

    #[test]
    fn reconnect_rechecks_both_rights_and_never_replays_actions() -> Result<(), InvalidId> {
        let s = scope()?;
        let mut guard = admitted(s);
        let fresh = Event::Online(Some(live(s, 120)));
        let plan = guard.plan(s, 120, 1, fresh);
        assert_eq!(plan.pending, PendingActions::Reauthorize);
        assert_eq!(plan.access.map(|w| w.reconnect_by), Ok(150));
        assert!(guard.plan(s, 140, 1, Event::Offline).can_display());

        let mut lost_read = live(s, 120);
        lost_read.read_until = 120;
        let mut revoked = live(s, 120);
        revoked.offline = None;
        for (event, reason) in [
            (Event::Revoked, Denial::Revoked),
            (Event::Online(None), Denial::Unverified),
            (Event::Online(Some(live(s, 119))), Denial::Unverified),
            (Event::Online(Some(live(s, 121))), Denial::Unverified),
            (Event::Online(Some(revoked)), Denial::OnlineOnly),
            (Event::Online(Some(lost_read)), Denial::Expired),
        ] {
            let mut guard = admitted(s);
            let plan = guard.plan(s, 120, 3, event);
            assert_eq!(plan.local_copies, 3);
            denied(plan, reason);
            denied(guard.plan(s, 120, 3, fresh), reason);
            denied(guard.plan(s, 121, 3, Event::Offline), reason);
        }
        Ok(())
    }

    #[test]
    fn pin_active_account_read_and_offline_grant_to_one_part() -> Result<(), InvalidId> {
        let s = scope()?;
        for other in [
            Scope { tenant_id: 9, ..s },
            Scope {
                actor_id: ActorId::new(9)?,
                ..s
            },
            Scope {
                device_id: NonZeroU64::MAX,
                ..s
            },
            Scope {
                mailbox_id: MailboxId::new(9)?,
                ..s
            },
            Scope {
                message_id: MessageId::new(9)?,
                ..s
            },
            Scope {
                part: Part::Metadata,
                ..s
            },
            Scope {
                part: Part::Attachment(NonZeroU64::MIN),
                ..s
            },
            Scope {
                generation: NonZeroU64::MAX,
                ..s
            },
        ] {
            let mut check = live(s, 110);
            check.offline = Some(grant(other));
            for (active, event) in [
                (other, Event::Offline),
                (s, Event::Online(Some(live(other, 110)))),
                (s, Event::Online(Some(check))),
            ] {
                denied(
                    admitted(s).plan(active, 110, 1, event),
                    Denial::ScopeMismatch,
                );
            }
        }
        let invalid = Scope { tenant_id: 0, ..s };
        let event = Event::Online(Some(live(invalid, 100)));
        denied(
            Guard::new(invalid).plan(invalid, 100, 1, event),
            Denial::ScopeMismatch,
        );
        Ok(())
    }

    #[test]
    fn invalid_times_and_clock_rollback_close_the_entry() -> Result<(), InvalidId> {
        let s = scope()?;
        let mut guard = admitted(s);
        assert!(guard.plan(s, 115, 1, Event::Offline).can_display());
        denied(guard.plan(s, 114, 1, Event::Offline), Denial::InvalidTime);
        denied(guard.plan(s, 116, 1, Event::Offline), Denial::InvalidTime);
        for now in [i64::MIN, 0, i64::MAX] {
            let event = Event::Online(Some(live(s, now)));
            denied(Guard::new(s).plan(s, now, 1, event), Denial::InvalidTime);
        }
        for (valid_from, expires_at, max_offline_seconds) in [
            (0, 200, 30),
            (101, 200, 30),
            (100, 100, 30),
            (100, i64::MAX, 30),
            (100, 200, 0),
        ] {
            let mut check = live(s, 100);
            check.offline = Some(OfflineGrant {
                scope: s,
                valid_from,
                expires_at,
                max_offline_seconds,
            });
            let event = Event::Online(Some(check));
            denied(Guard::new(s).plan(s, 100, 1, event), Denial::InvalidTime);
        }
        Ok(())
    }
}
