//! In-memory admission for one thread. Share the guard across sessions and
//! serialize calls with membership, archive and root changes. Bind the requested
//! scope to a fresh server lookup on every call. The writer must recheck access
//! under its lock and owns durable settings, auditing and reply enforcement.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::{Actor, Channel, Membership, Role};
use std::collections::HashMap;

/// One day. Retain timestamps for this long so increasing a live interval
/// applies equally to all participants, even after a capacity sweep.
pub const MAX_SLOW_MODE_MS: i64 = 86_400_000;
pub const MAX_TRACKED_USERS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub channel: Channel,
    /// The root message ID, never a reply ID.
    pub thread_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settings {
    pub locked: bool,
    /// Zero disables slow mode.
    pub slow_mode_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    DirectUser,
    Impersonation,
    Agent,
}

/// Current server projection for the requested thread. Resolve the scope
/// independently of the guard and use the verified principal's origin.
/// Omit membership for revoked, unentitled or invisible
/// targets, including roots below the viewer's guest history floor.
#[derive(Clone, Copy)]
pub struct Access {
    pub scope: Scope,
    pub actor: Actor,
    pub origin: Origin,
    pub membership: Option<Membership>,
    pub archived: bool,
    pub tombstoned: bool,
    pub allow_locked_moderator_replies: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Lock,
    Unlock,
    SetSlowMode { interval_ms: i64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Changed,
    Unchanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidInterval,
    Archived,
    Tombstoned,
    Locked,
    InvalidTime,
    RateLimited { retry_after_ms: i64 },
    AtCapacity,
}

fn validate_interval(ms: i64) -> Result<(), Denial> {
    if !(0..=MAX_SLOW_MODE_MS).contains(&ms) {
        return Err(Denial::InvalidInterval);
    }
    Ok(())
}

impl Access {
    fn require_direct_user(&self) -> Result<(), Denial> {
        if self.actor.guest || self.origin != Origin::DirectUser {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, scope: Scope) -> Result<Role, Denial> {
        let member = self.membership.ok_or(Denial::Forbidden)?;
        if self.scope != scope
            || self.actor.tenant_id != scope.channel.tenant_id
            || self.actor.user_id <= 0
            || member.user_id != self.actor.user_id
            || member.channel != scope.channel
            || !member.can_post
        {
            return Err(Denial::Forbidden);
        }
        Ok(member.role)
    }

    fn require_live(&self) -> Result<(), Denial> {
        if self.archived {
            return Err(Denial::Archived);
        }
        if self.tombstoned {
            return Err(Denial::Tombstoned);
        }
        Ok(())
    }
}

pub struct ThreadLockAclGuard {
    scope: Scope,
    settings: Settings,
    last_ms: i64,
    last_reply_ms: HashMap<i64, i64>,
}

impl ThreadLockAclGuard {
    /// Seed once from the authoritative thread, never from command fields.
    pub fn new(scope: Scope, settings: Settings) -> Result<Self, Denial> {
        if scope.channel.tenant_id <= 0 || scope.channel.channel_id <= 0 || scope.thread_id <= 0 {
            return Err(Denial::Forbidden);
        }
        validate_interval(settings.slow_mode_ms)?;
        Ok(Self {
            scope,
            settings,
            last_ms: 0,
            last_reply_ms: HashMap::new(),
        })
    }

    /// For the owning writer to persist after an admitted change.
    pub fn settings(&self) -> Settings {
        self.settings
    }

    /// Explicit changes are idempotent. Only disabling slow mode ends the
    /// current set of cooldowns. Lock and unlock preserve them.
    pub fn moderate(&mut self, access: Access, change: Change) -> Result<Decision, Denial> {
        let role = access.authorize(self.scope)?;
        access.require_direct_user()?;
        if role != Role::Moderator {
            return Err(Denial::Forbidden);
        }
        let mut next = self.settings;
        match change {
            Change::Lock => next.locked = true,
            Change::Unlock => next.locked = false,
            Change::SetSlowMode { interval_ms } => {
                validate_interval(interval_ms)?;
                next.slow_mode_ms = interval_ms;
            }
        }
        access.require_live()?;
        if next == self.settings {
            return Ok(Decision::Unchanged);
        }
        if self.last_ms.checked_add(next.slow_mode_ms).is_none() {
            return Err(Denial::InvalidTime);
        }
        if self.settings.slow_mode_ms != 0 && next.slow_mode_ms == 0 {
            self.last_reply_ms.clear();
        }
        self.settings = next;
        Ok(Decision::Changed)
    }

    /// Sample a non-negative monotonic server clock under the admission lock.
    /// A throttle observes time but never extends the user's cooldown. Charge
    /// on admission, even if a later send fails.
    pub fn admit_reply(&mut self, access: Access, now_ms: i64) -> Result<(), Denial> {
        let role = access.authorize(self.scope)?;
        access.require_live()?;
        if self.settings.locked
            && (!access.allow_locked_moderator_replies
                || role != Role::Moderator
                || access.require_direct_user().is_err())
        {
            return Err(Denial::Locked);
        }
        let interval = self.settings.slow_mode_ms;
        if now_ms < 0 || now_ms < self.last_ms || now_ms.checked_add(interval).is_none() {
            return Err(Denial::InvalidTime);
        }
        if interval == 0 {
            self.last_ms = now_ms;
            return Ok(());
        }
        let id = access.actor.user_id;
        if let Some(previous) = self.last_reply_ms.get_mut(&id) {
            let until = previous.checked_add(interval).ok_or(Denial::InvalidTime)?;
            if now_ms < until {
                let retry_after_ms = until.checked_sub(now_ms).ok_or(Denial::InvalidTime)?;
                self.last_ms = now_ms;
                return Err(Denial::RateLimited { retry_after_ms });
            }
            self.last_ms = now_ms;
            *previous = now_ms;
            return Ok(());
        }

        // Only new participants need a slot. Validate time before retiring
        // any records, and never let a subsequent clock rollback revive them.
        let cutoff = now_ms
            .checked_sub(MAX_SLOW_MODE_MS)
            .ok_or(Denial::InvalidTime)?;
        self.last_ms = now_ms;
        if self.last_reply_ms.len() >= MAX_TRACKED_USERS {
            self.last_reply_ms.retain(|_, last| *last > cutoff);
            if self.last_reply_ms.len() >= MAX_TRACKED_USERS {
                return Err(Denial::AtCapacity);
            }
        }
        self.last_reply_ms
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        self.last_reply_ms.insert(id, now_ms);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Change::{Lock, SetSlowMode, Unlock};
    use Decision::{Changed, Unchanged};
    use Denial::{
        Archived, AtCapacity, Forbidden, InvalidInterval, InvalidTime, Locked, RateLimited,
        Tombstoned,
    };

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const SCOPE: Scope = Scope {
        channel: CHANNEL,
        thread_id: 3,
    };
    const OPEN: Settings = Settings {
        locked: false,
        slow_mode_ms: 0,
    };
    const MOD: Access = access(4, Role::Moderator);
    const MEMBER: Access = access(5, Role::Member);
    const CHANGES: [Change; 3] = [Lock, Unlock, SetSlowMode { interval_ms: 10 }];

    const fn access(user_id: i64, role: Role) -> Access {
        Access {
            scope: SCOPE,
            actor: Actor {
                tenant_id: CHANNEL.tenant_id,
                user_id,
                guest: false,
            },
            origin: Origin::DirectUser,
            membership: Some(Membership {
                channel: CHANNEL,
                user_id,
                role,
                can_post: true,
            }),
            archived: false,
            tombstoned: false,
            allow_locked_moderator_replies: true,
        }
    }

    fn guard(slow_mode_ms: i64) -> ThreadLockAclGuard {
        ThreadLockAclGuard::new(
            SCOPE,
            Settings {
                slow_mode_ms,
                ..OPEN
            },
        )
        .unwrap()
    }

    fn assert_denied(access: Access, reason: Denial) {
        let mut guard = guard(10);
        let before = guard.settings();
        for change in CHANGES {
            assert_eq!(guard.moderate(access, change), Err(reason));
        }
        assert_eq!(guard.admit_reply(access, 100), Err(reason));
        assert_eq!(guard.settings(), before);
        assert_eq!(guard.admit_reply(MOD, 0), Ok(()));
    }

    #[test]
    fn invalid_scope_and_foreign_access_never_disclose_state() {
        let hidden = Access {
            archived: true,
            tombstoned: true,
            ..MOD
        };
        let member = MOD.membership.unwrap();
        for id in [-1, 0, 99] {
            for channel in [
                Channel {
                    tenant_id: id,
                    ..CHANNEL
                },
                Channel {
                    channel_id: id,
                    ..CHANNEL
                },
            ] {
                let scope = Scope { channel, ..SCOPE };
                if id <= 0 {
                    assert!(matches!(
                        ThreadLockAclGuard::new(scope, OPEN),
                        Err(Forbidden)
                    ));
                }
                assert_denied(Access { scope, ..hidden }, Forbidden);
                assert_denied(
                    Access {
                        membership: Some(Membership { channel, ..member }),
                        ..hidden
                    },
                    Forbidden,
                );
            }
            let scope = Scope {
                thread_id: id,
                ..SCOPE
            };
            if id <= 0 {
                assert!(matches!(
                    ThreadLockAclGuard::new(scope, OPEN),
                    Err(Forbidden)
                ));
            }
            assert_denied(Access { scope, ..hidden }, Forbidden);
            assert_denied(
                Access {
                    actor: Actor {
                        tenant_id: id,
                        ..MOD.actor
                    },
                    ..hidden
                },
                Forbidden,
            );
            assert_denied(
                Access {
                    actor: Actor {
                        user_id: id,
                        ..MOD.actor
                    },
                    ..hidden
                },
                Forbidden,
            );
        }
        assert_denied(access(0, Role::Moderator), Forbidden);
        assert_denied(
            Access {
                membership: None,
                ..hidden
            },
            Forbidden,
        );
        assert_denied(
            Access {
                membership: Some(Membership {
                    can_post: false,
                    ..member
                }),
                ..hidden
            },
            Forbidden,
        );
    }

    #[test]
    fn archive_and_tombstone_block_even_moderators_and_no_ops() {
        assert_denied(
            Access {
                archived: true,
                ..MOD
            },
            Archived,
        );
        assert_denied(
            Access {
                tombstoned: true,
                ..MOD
            },
            Tombstoned,
        );
        let mut guard = guard(0);
        assert_eq!(guard.moderate(MOD, Lock), Ok(Changed));
        let archived = Access {
            archived: true,
            ..MOD
        };
        assert_eq!(guard.moderate(archived, Unlock), Err(Archived));
        assert_eq!(guard.admit_reply(archived, 0), Err(Archived));
        assert_eq!(guard.admit_reply(MEMBER, 0), Err(Locked));
    }

    #[test]
    fn only_direct_non_guest_moderators_can_change_settings_or_use_lock_exception() {
        let mut guard = guard(0);
        assert_eq!(guard.moderate(MOD, Lock), Ok(Changed));
        assert_eq!(guard.moderate(MOD, Lock), Ok(Unchanged));
        let guest = Access {
            actor: Actor {
                guest: true,
                ..MOD.actor
            },
            ..MOD
        };
        for caller in [
            MEMBER,
            guest,
            Access {
                origin: Origin::Impersonation,
                ..MOD
            },
            Access {
                origin: Origin::Agent,
                ..MOD
            },
        ] {
            for change in CHANGES {
                assert_eq!(guard.moderate(caller, change), Err(Forbidden));
                assert_eq!(
                    guard.moderate(
                        Access {
                            archived: true,
                            ..caller
                        },
                        change
                    ),
                    Err(Forbidden)
                );
            }
            assert_eq!(guard.admit_reply(caller, 0), Err(Locked));
        }
        let strict = Access {
            allow_locked_moderator_replies: false,
            ..MOD
        };
        assert_eq!(guard.admit_reply(strict, 0), Err(Locked));
        assert_eq!(guard.admit_reply(MOD, 0), Ok(()));
        assert_eq!(guard.moderate(strict, Unlock), Ok(Changed));
        assert_eq!(guard.moderate(strict, Unlock), Ok(Unchanged));
        assert_eq!(guard.settings(), OPEN);
        assert_eq!(guard.admit_reply(MEMBER, 0), Ok(()));
        assert_eq!(guard.admit_reply(guest, 0), Ok(()));
    }

    #[test]
    fn intervals_are_bounded_and_bad_changes_preserve_charges() {
        let mut guard = guard(MAX_SLOW_MODE_MS);
        assert_eq!(guard.admit_reply(MEMBER, 0), Ok(()));
        for interval_ms in [-1, MAX_SLOW_MODE_MS + 1, i64::MAX] {
            let settings = Settings {
                slow_mode_ms: interval_ms,
                ..OPEN
            };
            assert!(matches!(
                ThreadLockAclGuard::new(SCOPE, settings),
                Err(InvalidInterval)
            ));
            assert_eq!(
                guard.moderate(MOD, SetSlowMode { interval_ms }),
                Err(InvalidInterval)
            );
        }
        assert_eq!(
            guard.admit_reply(MEMBER, MAX_SLOW_MODE_MS - 1),
            Err(RateLimited { retry_after_ms: 1 })
        );
        assert_eq!(guard.admit_reply(MEMBER, MAX_SLOW_MODE_MS), Ok(()));
    }

    #[test]
    fn denial_diagnostics_expose_only_the_reason_and_retry_delay() {
        let mut guard = guard(100);
        let caller = access(987_654_321, Role::Member);
        let forbidden = guard.moderate(caller, Lock).unwrap_err();
        assert_eq!(format!("{forbidden:?}"), "Forbidden");
        assert_eq!(guard.admit_reply(caller, 123_456), Ok(()));
        let throttled = guard.admit_reply(caller, 123_500).unwrap_err();
        assert_eq!(
            format!("{throttled:?}"),
            "RateLimited { retry_after_ms: 56 }"
        );
    }

    #[test]
    fn cooldowns_follow_users_through_lock_and_policy_changes() {
        let mut guard = guard(10);
        assert_eq!(guard.admit_reply(MEMBER, 1), Ok(()));
        assert_eq!(guard.moderate(MOD, Lock), Ok(Changed));
        assert_eq!(guard.admit_reply(MOD, 1), Ok(()));
        assert_eq!(
            guard.admit_reply(MOD, 2),
            Err(RateLimited { retry_after_ms: 9 })
        );
        let longer = SetSlowMode { interval_ms: 20 };
        assert_eq!(guard.moderate(MOD, longer), Ok(Changed));
        assert_eq!(guard.moderate(MOD, longer), Ok(Unchanged));
        assert_eq!(guard.admit_reply(MEMBER, 11), Err(Locked));
        assert_eq!(guard.moderate(MOD, Unlock), Ok(Changed));
        assert_eq!(
            guard.admit_reply(MEMBER, 11),
            Err(RateLimited { retry_after_ms: 10 })
        );
        assert_eq!(guard.admit_reply(MEMBER, 21), Ok(()));
        assert_eq!(
            guard.moderate(MOD, SetSlowMode { interval_ms: 0 }),
            Ok(Changed)
        );
        assert_eq!(guard.admit_reply(MEMBER, 21), Ok(()));
        assert_eq!(guard.admit_reply(MEMBER, 21), Ok(()));
        assert_eq!(guard.moderate(MOD, longer), Ok(Changed));
        assert_eq!(guard.admit_reply(MEMBER, 21), Ok(()));
        assert_eq!(
            guard.admit_reply(MEMBER, 21),
            Err(RateLimited { retry_after_ms: 20 })
        );
    }

    #[test]
    fn clock_is_monotonic_across_users_throttles_and_disabled_mode() {
        let mut guard = guard(0);
        assert_eq!(guard.admit_reply(MOD, -1), Err(InvalidTime));
        assert_eq!(guard.admit_reply(MEMBER, 5), Ok(()));
        assert_eq!(guard.admit_reply(MOD, 4), Err(InvalidTime));
        assert_eq!(
            guard.moderate(MOD, SetSlowMode { interval_ms: 5 }),
            Ok(Changed)
        );
        assert_eq!(guard.admit_reply(MOD, 5), Ok(()));
        assert_eq!(
            guard.admit_reply(MOD, 9),
            Err(RateLimited { retry_after_ms: 1 })
        );
        assert_eq!(guard.admit_reply(MEMBER, 8), Err(InvalidTime));
        assert_eq!(guard.admit_reply(MOD, 10), Ok(()));
        assert_eq!(guard.admit_reply(MEMBER, i64::MAX - 5), Ok(()));
        assert_eq!(guard.admit_reply(MOD, i64::MAX - 4), Err(InvalidTime));
        assert_eq!(
            guard.moderate(MOD, SetSlowMode { interval_ms: 6 }),
            Err(InvalidTime)
        );
        assert_eq!(guard.settings().slow_mode_ms, 5);
    }

    #[test]
    fn capacity_never_evicts_live_users_and_overflow_cannot_sweep() {
        let mut guard = guard(1);
        for id in 1..=i64::try_from(MAX_TRACKED_USERS).unwrap() {
            assert_eq!(guard.admit_reply(access(id, Role::Member), 0), Ok(()));
        }
        let other = access(i64::MAX, Role::Member);
        assert_eq!(guard.admit_reply(other, i64::MAX), Err(InvalidTime));
        assert_eq!(guard.admit_reply(other, 1), Err(AtCapacity));
        assert_eq!(guard.admit_reply(MEMBER, 1), Ok(()));
        assert_eq!(
            guard.moderate(
                MOD,
                SetSlowMode {
                    interval_ms: MAX_SLOW_MODE_MS
                }
            ),
            Ok(Changed)
        );
        assert_eq!(guard.admit_reply(other, MAX_SLOW_MODE_MS), Ok(()));
        assert_eq!(
            guard.admit_reply(MEMBER, MAX_SLOW_MODE_MS),
            Err(RateLimited { retry_after_ms: 1 })
        );
        assert_eq!(guard.last_reply_ms.len(), 2);
    }
}
