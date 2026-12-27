//! Local channel fan-out over server-projected membership and connection state.
//! Bind the tenant and actor to the verified principal. Supply only committed
//! typing signals, and omit users whose current authority is unknown. Use one
//! monotonic millisecond clock and share the policy across channels and sessions.
//! A queued plan carries no delivery authority. Resolve it against fresh state
//! immediately before sending, serialized with membership and session changes.
//! Presence is status only. Keep last-seen timestamps and calendar event
//! details out of both the roster and deliveries. Apply notification policy
//! separately from these passive updates.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet, VecDeque};

// Match the composer throttle and the Chat store's silence timeout.
pub const TYPING_INTERVAL_MS: u64 = 3_000;
pub const TYPING_TTL_MS: u64 = 4_000;
pub const MAX_FANOUT: usize = 256;
pub const MAX_ROSTER_ROWS: usize = 4_096;
pub const MAX_TYPING_USERS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    pub tenant_id: i64,
    pub channel_id: i64,
}

impl Channel {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.channel_id > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Membership {
    Member,
    /// Explicit guest admission for ephemeral signals in this channel.
    Guest {
        signals_allowed: bool,
    },
    Departed,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    pub channel: Channel,
    pub user_id: i64,
    /// Positive, never reused after removal, revocation or a new grant.
    pub generation: u64,
    pub membership: Membership,
    pub chat_entitled: bool,
    pub can_post: bool,
    /// Live connection state, independent of the user's visibility choice.
    pub online: bool,
    pub hidden: bool,
    pub dnd: bool,
    /// Current status approved for sharing with full members of this channel.
    pub calendar: CalendarStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalendarStatus {
    /// No free/busy disclosure. A connection alone does not imply availability.
    Unknown,
    Free,
    Busy,
    InMeeting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotificationPriority {
    Normal,
    Priority,
}

/// A directional grant from the recipient's current DND breakthrough list.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PriorityContact {
    pub tenant_id: i64,
    pub recipient_id: i64,
    pub sender_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signal {
    Presence,
    Typing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Offline,
    Dnd,
    /// Coarse online bit without a free/busy assertion.
    Online,
    Available,
    Busy,
    InMeeting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Update {
    Presence(Presence),
    /// Never restart the TTL on delivery. Discard at or after this instant.
    Typing {
        expires_at_ms: u64,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub struct Delivery {
    pub channel: Channel,
    pub sender_id: i64,
    pub recipient_id: i64,
    pub update: Update,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidRoster,
    Denied,
    RateLimited,
    AtCapacity,
    InvalidTime,
    Expired,
}

impl Member {
    fn admitted(&self) -> bool {
        self.channel.valid()
            && self.user_id > 0
            && self.chat_entitled
            && self.generation != 0
            && matches!(
                self.membership,
                Membership::Member
                    | Membership::Guest {
                        signals_allowed: true
                    }
            )
    }

    /// Gate a local alert for an authorized message using fresh server rows
    /// and recipient preferences at dispatch. Keep the decision private.
    /// A breakthrough never grants presence access or enables typing.
    pub fn allows_notification_from(
        &self,
        sender: &Self,
        priority: NotificationPriority,
        breakthroughs: &HashSet<PriorityContact>,
    ) -> bool {
        if self.channel != sender.channel
            || self.user_id == sender.user_id
            || !self.admitted()
            || !self.online
            || !sender.admitted()
            || !sender.can_post
        {
            return false;
        }
        !self.dnd
            || (priority == NotificationPriority::Priority
                && breakthroughs.contains(&PriorityContact {
                    tenant_id: self.channel.tenant_id,
                    recipient_id: self.user_id,
                    sender_id: sender.user_id,
                }))
    }

    fn visible_online(&self) -> bool {
        self.online && !self.hidden
    }

    fn can_send(&self, signal: Signal) -> bool {
        self.admitted()
            && (signal == Signal::Presence || (self.can_post && self.visible_online() && !self.dnd))
    }

    fn can_receive(&self, signal: Signal) -> bool {
        self.admitted() && self.visible_online() && (signal == Signal::Presence || !self.dnd)
    }

    // A guest on either side restricts presence to the co-member online bit.
    fn presence_for(&self, viewer: &Self) -> Presence {
        if !self.visible_online() {
            Presence::Offline
        } else if self.membership != Membership::Member || viewer.membership != Membership::Member {
            Presence::Online
        } else if self.dnd {
            Presence::Dnd
        } else {
            match self.calendar {
                CalendarStatus::Unknown => Presence::Online,
                CalendarStatus::Free => Presence::Available,
                CalendarStatus::Busy => Presence::Busy,
                CalendarStatus::InMeeting => Presence::InMeeting,
            }
        }
    }
}

fn roster(channel: Channel, rows: &[Member]) -> Result<BTreeMap<i64, &Member>, PolicyError> {
    if !channel.valid() || rows.len() > MAX_ROSTER_ROWS {
        return Err(PolicyError::InvalidRoster);
    }
    let mut members = BTreeMap::new();
    for row in rows.iter().filter(|row| row.channel == channel) {
        // Check even rows beyond the fan-out cap. A conflicting revocation
        // must never lose to an earlier active row.
        if row.user_id <= 0
            || members
                .insert(row.user_id, row)
                .is_some_and(|old| old != row)
        {
            return Err(PolicyError::InvalidRoster);
        }
    }
    Ok(members)
}

type UserKey = (i64, i64); // tenant, user

/// Cooldowns survive channel changes, disconnects and re-joins. One expiry
/// per key, in admission order, keeps cleanup bounded without evicting live keys.
#[derive(Default)]
pub struct PresenceTypingPolicy {
    limited: HashSet<UserKey>,
    expirations: VecDeque<(u64, UserKey)>,
    last_ms: u64,
}

impl PresenceTypingPolicy {
    fn admit_typing(&mut self, key: UserKey, now_ms: u64) -> Result<u64, PolicyError> {
        let expires_at = now_ms
            .checked_add(TYPING_TTL_MS)
            .ok_or(PolicyError::InvalidTime)?;
        let retry_at = now_ms
            .checked_add(TYPING_INTERVAL_MS)
            .ok_or(PolicyError::InvalidTime)?;
        if now_ms < self.last_ms {
            return Err(PolicyError::InvalidTime);
        }
        self.last_ms = now_ms;
        while let Some((until, user)) = self.expirations.front().copied() {
            if until > now_ms {
                break;
            }
            self.expirations.pop_front();
            self.limited.remove(&user);
        }
        if self.limited.contains(&key) {
            return Err(PolicyError::RateLimited);
        }
        if self.limited.len() >= MAX_TYPING_USERS {
            return Err(PolicyError::AtCapacity);
        }
        self.limited.insert(key);
        self.expirations.push_back((retry_at, key));
        Ok(expires_at)
    }

    /// Select up to [MAX_FANOUT] distinct eligible peers in ascending user ID
    /// order. Include the sender in the roster. A typing admission consumes
    /// one slot even if all peers later disappear.
    pub fn prepare(
        &mut self,
        channel: Channel,
        actor_id: i64,
        signal: Signal,
        now_ms: u64,
        rows: &[Member],
    ) -> Result<PendingFanout, PolicyError> {
        let members = roster(channel, rows)?;
        let sender = members
            .get(&actor_id)
            .filter(|m| m.can_send(signal))
            .ok_or(PolicyError::Denied)?;
        let expires_at_ms = match signal {
            Signal::Presence => None,
            Signal::Typing => Some(self.admit_typing((channel.tenant_id, actor_id), now_ms)?),
        };
        let peers = members
            .values()
            .filter(|m| m.user_id != actor_id && m.can_receive(signal))
            .take(MAX_FANOUT)
            .map(|m| (m.user_id, m.generation))
            .collect();
        Ok(PendingFanout {
            channel,
            actor_id,
            generation: sender.generation,
            peers,
            issued_at_ms: now_ms,
            expires_at_ms,
        })
    }
}

/// A one-shot plan retains only IDs and grant generations from the roster.
#[derive(Debug)]
pub struct PendingFanout {
    channel: Channel,
    actor_id: i64,
    generation: u64,
    peers: Vec<(i64, u64)>,
    issued_at_ms: u64,
    expires_at_ms: Option<u64>,
}

impl PendingFanout {
    /// Recompute presence at dispatch. Never backfill a missing peer with
    /// someone who was outside the original audience.
    pub fn resolve(self, now_ms: u64, current: &[Member]) -> Result<Vec<Delivery>, PolicyError> {
        if now_ms < self.issued_at_ms {
            return Err(PolicyError::InvalidTime);
        }
        let signal = match self.expires_at_ms {
            Some(end) if now_ms >= end => return Err(PolicyError::Expired),
            Some(_) => Signal::Typing,
            None => Signal::Presence,
        };
        let members = roster(self.channel, current)?;
        let sender = members
            .get(&self.actor_id)
            .filter(|m| m.generation == self.generation && m.can_send(signal))
            .ok_or(PolicyError::Denied)?;
        let mut deliveries = Vec::new();
        for (recipient_id, generation) in self.peers {
            let Some(peer) = members
                .get(&recipient_id)
                .filter(|m| m.generation == generation && m.can_receive(signal))
            else {
                continue;
            };
            let update = match self.expires_at_ms {
                Some(expires_at_ms) => Update::Typing { expires_at_ms },
                None => Update::Presence(sender.presence_for(peer)),
            };
            deliveries.push(Delivery {
                channel: self.channel,
                sender_id: self.actor_id,
                recipient_id,
                update,
            });
        }
        Ok(deliveries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use NotificationPriority::{Normal, Priority};

    const ROOM: Channel = Channel {
        tenant_id: 1,
        channel_id: 7,
    };
    const OTHER_ROOM: Channel = Channel {
        channel_id: 8,
        ..ROOM
    };
    const OTHER_TENANT: Channel = Channel {
        tenant_id: 2,
        ..ROOM
    };
    const GRANT: PriorityContact = PriorityContact {
        tenant_id: ROOM.tenant_id,
        recipient_id: 2,
        sender_id: 1,
    };

    fn member(user_id: i64) -> Member {
        Member {
            channel: ROOM,
            user_id,
            generation: 1,
            membership: Membership::Member,
            chat_entitled: true,
            can_post: true,
            online: true,
            hidden: false,
            dnd: false,
            calendar: CalendarStatus::Unknown,
        }
    }

    fn plan(signal: Signal, rows: &[Member]) -> Result<PendingFanout, PolicyError> {
        PresenceTypingPolicy::default().prepare(ROOM, 1, signal, 100, rows)
    }

    fn delivery(recipient_id: i64, update: Update) -> Delivery {
        Delivery {
            channel: ROOM,
            sender_id: 1,
            recipient_id,
            update,
        }
    }

    fn ineligible() -> [Member; 7] {
        [
            Member {
                channel: OTHER_TENANT,
                ..member(1)
            },
            Member {
                channel: OTHER_ROOM,
                ..member(1)
            },
            Member {
                generation: 0,
                ..member(1)
            },
            Member {
                chat_entitled: false,
                ..member(1)
            },
            Member {
                membership: Membership::Revoked,
                ..member(1)
            },
            Member {
                membership: Membership::Departed,
                ..member(1)
            },
            Member {
                membership: Membership::Guest {
                    signals_allowed: false,
                },
                ..member(1)
            },
        ]
    }

    #[test]
    fn dnd_needs_both_priority_and_a_current_directional_grant() {
        let sender = member(1);
        let mut recipient = Member {
            calendar: CalendarStatus::InMeeting,
            ..member(2)
        };
        let mut grants = HashSet::from([
            PriorityContact {
                tenant_id: OTHER_TENANT.tenant_id,
                ..GRANT
            },
            PriorityContact {
                recipient_id: 3,
                ..GRANT
            },
            PriorityContact {
                sender_id: 3,
                ..GRANT
            },
            PriorityContact {
                sender_id: 2,
                recipient_id: 1,
                ..GRANT
            },
        ]);
        assert!(recipient.allows_notification_from(&sender, Normal, &grants));
        recipient.dnd = true;
        assert!(!recipient.allows_notification_from(&sender, Normal, &grants));
        assert!(!recipient.allows_notification_from(&sender, Priority, &grants));
        grants.insert(GRANT);
        assert!(!recipient.allows_notification_from(&sender, Normal, &grants));
        assert!(recipient.allows_notification_from(&sender, Priority, &grants));
        let rows = [sender, recipient];
        assert_eq!(
            plan(Signal::Typing, &rows).unwrap().resolve(101, &rows),
            Ok(vec![])
        );
        grants.remove(&GRANT);
        assert!(!recipient.allows_notification_from(&sender, Priority, &grants));
        recipient.dnd = false;
        assert!(recipient.allows_notification_from(&sender, Normal, &grants));
    }

    #[test]
    fn priority_never_bypasses_channel_scope_or_current_authority() {
        let grants = HashSet::from([GRANT]);
        let recipient = Member {
            dnd: true,
            ..member(2)
        };
        for invalid in ineligible() {
            assert!(!recipient.allows_notification_from(&invalid, Priority, &grants));
            assert!(!member(2).allows_notification_from(&invalid, Normal, &grants));
            let target = Member {
                user_id: 2,
                dnd: true,
                ..invalid
            };
            assert!(!target.allows_notification_from(&member(1), Priority, &grants));
        }
        let read_only = Member {
            can_post: false,
            ..member(1)
        };
        assert!(!recipient.allows_notification_from(&read_only, Priority, &grants));
        let offline = Member {
            online: false,
            ..recipient
        };
        assert!(!offline.allows_notification_from(&member(1), Priority, &grants));
        let other_sender = Member {
            channel: OTHER_TENANT,
            ..member(1)
        };
        let other_recipient = Member {
            channel: OTHER_TENANT,
            ..recipient
        };
        assert!(!other_recipient.allows_notification_from(&other_sender, Priority, &grants));
    }

    #[test]
    fn matching_grants_cannot_authorize_invalid_identifiers_or_self_alerts() {
        for (tenant_id, channel_id, sender_id, recipient_id) in [
            (0, 7, 1, 2),
            (1, -1, 1, 2),
            (1, 7, 0, 2),
            (1, 7, 1, 0),
            (1, 7, 1, 1),
        ] {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            let sender = Member {
                channel,
                ..member(sender_id)
            };
            let recipient = Member {
                channel,
                dnd: true,
                ..member(recipient_id)
            };
            let grants = HashSet::from([PriorityContact {
                tenant_id,
                sender_id,
                recipient_id,
            }]);
            assert!(!recipient.allows_notification_from(&sender, Priority, &grants));
        }
    }

    #[test]
    fn dispatch_uses_current_calendar_unless_hidden_offline_or_dnd() {
        let initial = [member(1), member(2)];
        let check = |sender, expected| {
            assert_eq!(
                plan(Signal::Presence, &initial)
                    .unwrap()
                    .resolve(101, &[sender, member(2)]),
                Ok(vec![delivery(2, Update::Presence(expected))])
            );
        };
        for (calendar, status) in [
            (CalendarStatus::Unknown, Presence::Online),
            (CalendarStatus::Free, Presence::Available),
            (CalendarStatus::Busy, Presence::Busy),
            (CalendarStatus::InMeeting, Presence::InMeeting),
        ] {
            let mut sender = Member {
                calendar,
                ..member(1)
            };
            check(sender, status);
            sender.dnd = true;
            check(sender, Presence::Dnd);
            sender.hidden = true;
            check(sender, Presence::Offline);
            sender.hidden = false;
            sender.online = false;
            check(sender, Presence::Offline);
        }
    }

    #[test]
    fn clearing_dnd_restores_current_status_only_for_full_members() {
        let guest = Membership::Guest {
            signals_allowed: true,
        };
        let mut rows = [
            Member {
                dnd: true,
                calendar: CalendarStatus::Free,
                ..member(1)
            },
            member(2),
            Member {
                membership: guest,
                ..member(3)
            },
        ];
        let pending = plan(Signal::Presence, &rows).unwrap();
        rows[0].dnd = false;
        rows[0].calendar = CalendarStatus::InMeeting;
        assert_eq!(
            pending.resolve(101, &rows),
            Ok(vec![
                delivery(2, Update::Presence(Presence::InMeeting)),
                delivery(3, Update::Presence(Presence::Online)),
            ])
        );
        rows[0].membership = guest;
        let rows = &rows[..2];
        assert_eq!(
            plan(Signal::Presence, rows).unwrap().resolve(101, rows),
            Ok(vec![delivery(2, Update::Presence(Presence::Online))])
        );
    }

    #[test]
    fn hidden_and_offline_send_the_same_status_only_to_admitted_peers() {
        let initial = [
            member(1),
            member(2),
            Member {
                membership: Membership::Guest {
                    signals_allowed: true,
                },
                ..member(3)
            },
            member(4),
        ];
        let hidden = Member {
            hidden: true,
            calendar: CalendarStatus::Busy,
            ..member(1)
        };
        let offline = Member {
            online: false,
            ..member(1)
        };
        for sender in [hidden, offline] {
            let mut current = initial;
            current[0] = sender;
            current[3].channel = OTHER_TENANT;
            assert_eq!(
                plan(Signal::Presence, &initial)
                    .unwrap()
                    .resolve(101, &current),
                Ok(vec![
                    delivery(2, Update::Presence(Presence::Offline)),
                    delivery(3, Update::Presence(Presence::Offline)),
                ])
            );
        }
    }

    #[test]
    fn both_endpoints_need_current_same_tenant_and_channel_membership() {
        for signal in [Signal::Presence, Signal::Typing] {
            for invalid in ineligible() {
                assert_eq!(
                    plan(signal, &[invalid, member(2)]).unwrap_err(),
                    PolicyError::Denied
                );
                let rows = [
                    member(1),
                    Member {
                        user_id: 2,
                        ..invalid
                    },
                ];
                let pending = plan(signal, &rows).unwrap();
                assert_eq!(pending.resolve(101, &[member(1), member(2)]), Ok(vec![]));
            }
        }
    }

    #[test]
    fn guest_presence_is_coarse_and_read_only_guests_cannot_type() {
        let guest = Member {
            membership: Membership::Guest {
                signals_allowed: true,
            },
            can_post: false,
            ..member(3)
        };
        let rows = [
            Member {
                dnd: true,
                ..member(1)
            },
            member(2),
            guest,
        ];
        assert_eq!(
            plan(Signal::Presence, &rows).unwrap().resolve(100, &rows),
            Ok(vec![
                delivery(2, Update::Presence(Presence::Dnd)),
                delivery(3, Update::Presence(Presence::Online)),
            ])
        );
        let rows = [
            Member {
                user_id: 1,
                dnd: true,
                ..guest
            },
            member(2),
        ];
        assert_eq!(
            plan(Signal::Presence, &rows).unwrap().resolve(100, &rows),
            Ok(vec![delivery(2, Update::Presence(Presence::Online))])
        );
        let rows = [
            Member {
                user_id: 1,
                ..guest
            },
            member(2),
        ];
        assert_eq!(
            plan(Signal::Typing, &rows).unwrap_err(),
            PolicyError::Denied
        );
        let rows = [
            Member {
                can_post: true,
                ..rows[0]
            },
            member(2),
        ];
        assert_eq!(
            plan(Signal::Typing, &rows).unwrap().resolve(100, &rows),
            Ok(vec![delivery(
                2,
                Update::Typing {
                    expires_at_ms: 4_100
                }
            )])
        );
    }

    #[test]
    fn offline_hidden_and_dnd_suppress_typing_in_either_direction() {
        let initial = [member(1), member(2)];
        let offline = Member {
            online: false,
            dnd: true,
            ..member(1)
        };
        assert_eq!(
            plan(Signal::Presence, &initial)
                .unwrap()
                .resolve(101, &[offline, member(2)]),
            Ok(vec![delivery(2, Update::Presence(Presence::Offline))])
        );
        for sender in [
            offline,
            Member {
                hidden: true,
                calendar: CalendarStatus::InMeeting,
                ..member(1)
            },
            Member {
                dnd: true,
                ..member(1)
            },
            Member {
                online: false,
                ..member(1)
            },
        ] {
            let rows = [sender, member(2)];
            assert_eq!(
                plan(Signal::Typing, &rows).unwrap_err(),
                PolicyError::Denied
            );
            assert_eq!(
                plan(Signal::Typing, &initial).unwrap().resolve(101, &rows),
                Err(PolicyError::Denied)
            );
            let rows = [
                member(1),
                Member {
                    user_id: 2,
                    ..sender
                },
            ];
            assert_eq!(
                plan(Signal::Typing, &rows).unwrap().resolve(101, &initial),
                Ok(vec![])
            );
            assert_eq!(
                plan(Signal::Typing, &initial).unwrap().resolve(101, &rows),
                Ok(vec![])
            );
        }
    }

    #[test]
    fn queued_signals_lose_authority_on_departure_revocation_or_rejoin() {
        let initial = [member(1), member(2), member(3)];
        for signal in [Signal::Presence, Signal::Typing] {
            let dispatch = |rows: &[Member]| plan(signal, &initial).unwrap().resolve(101, rows);
            assert_eq!(dispatch(&[member(2)]), Err(PolicyError::Denied));
            assert_eq!(dispatch(&[member(1), member(4)]), Ok(vec![]));
            let rejoined = Member {
                generation: 2,
                ..member(1)
            };
            for changed in ineligible().into_iter().chain([rejoined]) {
                assert_eq!(dispatch(&[changed, member(2)]), Err(PolicyError::Denied));
                let rows = [
                    member(1),
                    Member {
                        user_id: 2,
                        ..changed
                    },
                    member(3),
                    member(4),
                ];
                let deliveries = dispatch(&rows).unwrap();
                assert_eq!(deliveries.len(), 1);
                assert_eq!(deliveries[0].recipient_id, 3);
            }
        }
    }

    #[test]
    fn typing_budget_spans_channels_but_isolated_by_tenant_and_user() {
        let mut policy = PresenceTypingPolicy::default();
        let mut send = |channel, id, time| {
            let row = Member {
                channel,
                ..member(id)
            };
            policy.prepare(channel, id, Signal::Typing, time, &[row])
        };
        let first = send(ROOM, 1, 0).unwrap();
        assert!(send(ROOM, 2, 0).is_ok());
        assert!(send(OTHER_TENANT, 1, 0).is_ok());
        assert_eq!(
            send(OTHER_ROOM, 1, 2_999).unwrap_err(),
            PolicyError::RateLimited
        );
        assert!(send(OTHER_ROOM, 1, 3_000).is_ok());
        assert_eq!(
            first.resolve(4_000, &[member(1)]),
            Err(PolicyError::Expired)
        );
    }

    #[test]
    fn delayed_delivery_preserves_deadline_and_fails_closed_on_invalid_time() {
        let rows = [member(1), member(2)];
        let dispatch = |time| plan(Signal::Typing, &rows).unwrap().resolve(time, &rows);
        assert_eq!(dispatch(99), Err(PolicyError::InvalidTime));
        assert_eq!(
            dispatch(4_099),
            Ok(vec![delivery(
                2,
                Update::Typing {
                    expires_at_ms: 4_100
                }
            )])
        );
        assert_eq!(dispatch(4_100), Err(PolicyError::Expired));
        let mut policy = PresenceTypingPolicy::default();
        assert_eq!(
            policy
                .prepare(ROOM, 1, Signal::Typing, u64::MAX, &rows)
                .unwrap_err(),
            PolicyError::InvalidTime
        );
        assert!(policy.prepare(ROOM, 1, Signal::Typing, 5, &rows).is_ok());
        assert_eq!(
            policy
                .prepare(ROOM, 2, Signal::Typing, 4, &rows)
                .unwrap_err(),
            PolicyError::InvalidTime
        );
    }

    #[test]
    fn full_limiter_rejects_new_users_until_expiry_without_evicting_live_keys() {
        let mut policy = PresenceTypingPolicy::default();
        for tenant in 1..=MAX_TYPING_USERS {
            policy
                .admit_typing((i64::try_from(tenant).unwrap(), 1), 0)
                .unwrap();
        }
        assert_eq!(policy.admit_typing((1, 2), 1), Err(PolicyError::AtCapacity));
        assert_eq!(
            policy.admit_typing((1, 1), 1),
            Err(PolicyError::RateLimited)
        );
        assert!(policy.admit_typing((1, 2), TYPING_INTERVAL_MS).is_ok());
        assert_eq!(policy.limited.len(), 1);
        assert_eq!(policy.expirations.len(), 1);
    }

    #[test]
    fn cap_applies_after_dedup_and_filtering_and_never_masks_a_conflict() {
        let mut rows: Vec<_> = (1..=300).rev().map(member).collect();
        rows.extend([member(1), member(2), member(2)]);
        let pending = plan(Signal::Presence, &rows).unwrap();
        let updates = pending.resolve(100, &rows).unwrap();
        let expected: Vec<_> = (2..=257)
            .map(|id| delivery(id, Update::Presence(Presence::Online)))
            .collect();
        assert_eq!(updates, expected);
        let pending = plan(Signal::Typing, &rows).unwrap();
        rows.push(Member {
            membership: Membership::Revoked,
            ..member(2)
        });
        assert_eq!(pending.resolve(101, &rows), Err(PolicyError::InvalidRoster));
        assert_eq!(
            plan(Signal::Presence, &rows).unwrap_err(),
            PolicyError::InvalidRoster
        );
    }

    #[test]
    fn invalid_scope_and_oversized_rosters_fail_without_consuming_budget() {
        let mut policy = PresenceTypingPolicy::default();
        let mut check =
            |channel, rows: &[Member]| policy.prepare(channel, 1, Signal::Typing, 0, rows);
        for channel in [
            Channel {
                tenant_id: 0,
                ..ROOM
            },
            Channel {
                channel_id: -1,
                ..ROOM
            },
        ] {
            assert_eq!(
                check(
                    channel,
                    &[Member {
                        channel,
                        ..member(1)
                    }]
                )
                .unwrap_err(),
                PolicyError::InvalidRoster
            );
        }
        assert_eq!(
            check(ROOM, &[member(1), member(0)]).unwrap_err(),
            PolicyError::InvalidRoster
        );
        assert_eq!(
            check(ROOM, &vec![member(1); MAX_ROSTER_ROWS + 1]).unwrap_err(),
            PolicyError::InvalidRoster
        );
        assert!(check(ROOM, &vec![member(1); MAX_ROSTER_ROWS]).is_ok());
    }
}
