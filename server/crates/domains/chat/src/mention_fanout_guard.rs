//! Process-local mention admission. Share one guard across senders and sample
//! a monotonic server clock under its lock. Supply a verified actor and a fresh
//! channel snapshot. Recheck authority and recipients in the writing transaction.
//! This preflight does not enable new wire values or override other send gates.
#![forbid(unsafe_code)]

pub use crate::message_rate_guard::{Actor, Channel, Membership, Message, Role};
use crate::message_rate_guard::{
    GUEST_MAX_BODY_BYTES, GUEST_MAX_MENTIONS, MAX_BODY_BYTES, MAX_MENTIONS,
};
use crate::presence_typing_policy::MAX_ROSTER_ROWS;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

pub const MAX_TRACKED_CHANNELS: usize = 4_096;
pub const MAX_COOLDOWN_MS: u64 = 86_400_000;

/// Effective server policy for this channel. Measure the entire channel
/// including the sender, even for an online-only @here broadcast.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Above this size only moderators (including owners) can broadcast.
    /// Set to zero for an admins-only channel.
    pub member_threshold: usize,
    /// Absolute broadcast ceiling, including for moderators.
    pub max_broadcast_members: usize,
    /// Positive, bounded by Chat's send limit. Guests retain their lower cap.
    pub max_individual_mentions: usize,
    /// From one millisecond through one day, fixed at admission.
    pub cooldown_ms: u64,
}

/// Complete current membership in strictly increasing user ID order. Obtain
/// the total independently in the same snapshot to detect paged rosters.
/// Omit revoked users and fold posting restrictions into each row's can_post.
#[derive(Clone, Copy)]
pub struct ChannelSnapshot<'a> {
    pub channel: Channel,
    pub policy: Policy,
    pub member_count: usize,
    pub members: &'a [Membership],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidPolicy,
    InvalidRoster,
    Denied,
    InvalidBody,
    InvalidBroadcast,
    TooManyMentions,
    FanoutLimit,
    InvalidTime,
    Cooldown { retry_after_ms: u64 },
    AtCapacity,
}

impl ChannelSnapshot<'_> {
    fn member(&self, user_id: i64) -> Result<&Membership, PolicyError> {
        self.members
            .binary_search_by_key(&user_id, |row| row.user_id)
            .ok()
            .and_then(|index| self.members.get(index))
            .ok_or(PolicyError::Denied)
    }

    fn authorize(&self, actor: Actor, target: Channel) -> Result<Role, PolicyError> {
        let policy = self.policy;
        if !(1..=MAX_ROSTER_ROWS).contains(&policy.max_broadcast_members)
            || policy.member_threshold > policy.max_broadcast_members
            || !(1..=MAX_MENTIONS).contains(&policy.max_individual_mentions)
            || !(1..=MAX_COOLDOWN_MS).contains(&policy.cooldown_ms)
        {
            return Err(PolicyError::InvalidPolicy);
        }
        if actor.tenant_id <= 0
            || actor.user_id <= 0
            || actor.tenant_id != target.tenant_id
            || target.channel_id <= 0
            || target != self.channel
        {
            return Err(PolicyError::Denied);
        }
        if !(1..=MAX_ROSTER_ROWS).contains(&self.member_count)
            || self.members.len() != self.member_count
        {
            return Err(PolicyError::InvalidRoster);
        }
        let mut previous = 0;
        for row in self.members {
            if row.channel != target || row.user_id <= previous {
                return Err(PolicyError::InvalidRoster);
            }
            previous = row.user_id;
        }
        let sender = self.member(actor.user_id)?;
        if !sender.can_post {
            return Err(PolicyError::Denied);
        }
        Ok(sender.role)
    }

    fn check_mentions(&self, actor: Actor, message: Message<'_>) -> Result<bool, PolicyError> {
        let role = self.authorize(actor, message.channel)?;
        let policy = self.policy;
        let (bytes, limit) = if actor.guest {
            (
                GUEST_MAX_BODY_BYTES,
                policy.max_individual_mentions.min(GUEST_MAX_MENTIONS),
            )
        } else {
            (MAX_BODY_BYTES, policy.max_individual_mentions)
        };
        if message.body.len() > bytes {
            return Err(PolicyError::InvalidBody);
        }
        // A selected mention normally appears in both forms. Bound each
        // independently before deduplication so repeated IDs still cost slots.
        if message.mentions.len() > limit {
            return Err(PolicyError::TooManyMentions);
        }
        for &id in message.mentions {
            self.member(id)?;
        }
        if !has_broadcast(message.body, message.broadcast, limit)? {
            return Ok(false);
        }
        if actor.guest || (self.member_count > policy.member_threshold && role != Role::Moderator) {
            return Err(PolicyError::Denied);
        }
        if self.member_count > policy.max_broadcast_members {
            return Err(PolicyError::FanoutLimit);
        }
        Ok(true)
    }
}

const BROADCASTS: [&str; 3] = ["all", "channel", "here"];

fn has_broadcast(
    body: &str,
    wire: Option<&str>,
    mut remaining: usize,
) -> Result<bool, PolicyError> {
    if wire.is_some_and(|value| !BROADCASTS.contains(&value)) {
        return Err(PolicyError::InvalidBroadcast);
    }
    if body.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(
                c,
                '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )
    }) {
        return Err(PolicyError::InvalidBody);
    }

    // Follow message_rate_guard's email and adjacent-token boundaries.
    // Permit one visible broadcast and its matching structured selection.
    let mut visible = false;
    for token in body.split(|c: char| c != '@' && c != '_' && !c.is_alphanumeric()) {
        let Some((prefix, names)) = token.split_once('@') else {
            continue;
        };
        if !prefix.is_empty() && prefix.is_ascii() && !names.contains('@') {
            continue;
        }
        for name in names.split('@').filter(|s| !s.is_empty()) {
            if let Some(kind) = BROADCASTS
                .into_iter()
                .find(|kind| name.eq_ignore_ascii_case(kind))
            {
                if visible || wire.is_some_and(|value| value != kind) {
                    return Err(PolicyError::InvalidBroadcast);
                }
                visible = true;
            } else {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or(PolicyError::TooManyMentions)?;
            }
        }
    }
    Ok(wire.is_some() || visible)
}

type ChannelKey = (i64, i64); // tenant, channel

/// Each live channel has one deadline shared by every sender and broadcast kind.
/// Policies can differ by channel, so expiry order can differ from send order.
#[derive(Default)]
pub struct MentionFanoutGuard {
    deadlines: HashMap<ChannelKey, u64>,
    expirations: BinaryHeap<Reverse<(u64, ChannelKey)>>,
    last_ms: u64,
}

impl MentionFanoutGuard {
    /// Charge the configured interval on broadcast admission, even if delivery
    /// later fails. Other messages and refusals never start or extend a cooldown.
    pub fn admit(
        &mut self,
        actor: Actor,
        snapshot: ChannelSnapshot<'_>,
        message: Message<'_>,
        now_ms: u64,
    ) -> Result<(), PolicyError> {
        let broadcast = snapshot.check_mentions(actor, message)?;
        if now_ms < self.last_ms {
            return Err(PolicyError::InvalidTime);
        }
        let deadline = now_ms
            .checked_add(snapshot.policy.cooldown_ms)
            .ok_or(PolicyError::InvalidTime)?;
        self.last_ms = now_ms;
        if !broadcast {
            return Ok(());
        }
        while let Some(&Reverse((until, key))) = self.expirations.peek() {
            if until > now_ms {
                break;
            }
            self.expirations.pop();
            self.deadlines.remove(&key);
        }
        let key = (snapshot.channel.tenant_id, snapshot.channel.channel_id);
        if let Some(until) = self.deadlines.get(&key) {
            return Err(PolicyError::Cooldown {
                retry_after_ms: until.checked_sub(now_ms).ok_or(PolicyError::InvalidTime)?,
            });
        }
        if self.deadlines.len() >= MAX_TRACKED_CHANNELS {
            return Err(PolicyError::AtCapacity);
        }
        self.deadlines
            .try_reserve(1)
            .map_err(|_| PolicyError::AtCapacity)?;
        self.expirations
            .try_reserve(1)
            .map_err(|_| PolicyError::AtCapacity)?;
        self.deadlines.insert(key, deadline);
        self.expirations.push(Reverse((deadline, key)));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::PolicyError::*;
    use super::*;

    const ROOM: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const USER: Actor = Actor {
        tenant_id: ROOM.tenant_id,
        user_id: 101,
        guest: false,
    };
    const OWNER: Actor = Actor {
        user_id: 202,
        ..USER
    };
    const MEMBER: Membership = Membership {
        channel: ROOM,
        user_id: USER.user_id,
        role: Role::Member,
        can_post: true,
    };
    const MODERATOR: Membership = Membership {
        user_id: OWNER.user_id,
        role: Role::Moderator,
        ..MEMBER
    };
    const POLICY: Policy = Policy {
        member_threshold: 2,
        max_broadcast_members: 3,
        max_individual_mentions: 2,
        cooldown_ms: 100,
    };
    const SNAPSHOT: ChannelSnapshot<'static> = ChannelSnapshot {
        channel: ROOM,
        policy: POLICY,
        member_count: 2,
        members: &[MEMBER, MODERATOR],
    };
    const TEXT: Message<'static> = Message {
        channel: ROOM,
        body: "hello",
        mentions: &[],
        broadcast: None,
    };

    fn broadcast(kind: &str) -> Message<'_> {
        Message {
            broadcast: Some(kind),
            ..TEXT
        }
    }

    #[test]
    fn every_kind_checks_threshold_and_absolute_cap_including_here() -> Result<(), PolicyError> {
        let rows = [
            MEMBER,
            MODERATOR,
            Membership {
                user_id: 303,
                ..MEMBER
            },
            Membership {
                user_id: 404,
                ..MEMBER
            },
        ];
        for kind in BROADCASTS {
            let mut guard = MentionFanoutGuard::default();
            let at_cap = ChannelSnapshot {
                members: rows.get(..3).ok_or(InvalidRoster)?,
                member_count: 3,
                ..SNAPSHOT
            };
            let over = ChannelSnapshot {
                members: &rows,
                member_count: 4,
                ..SNAPSHOT
            };
            assert_eq!(guard.admit(USER, at_cap, broadcast(kind), 0), Err(Denied));
            assert_eq!(
                guard.admit(OWNER, over, broadcast(kind), 0),
                Err(FanoutLimit)
            );
            guard.admit(
                USER,
                over,
                Message {
                    mentions: &[303],
                    ..TEXT
                },
                0,
            )?;
            guard.admit(OWNER, at_cap, broadcast(kind), 0)?;
            guard.admit(USER, SNAPSHOT, broadcast(kind), 100)?;
        }
        let admins = ChannelSnapshot {
            policy: Policy {
                member_threshold: 0,
                ..POLICY
            },
            ..SNAPSHOT
        };
        assert_eq!(admins.check_mentions(USER, broadcast("all")), Err(Denied));
        Ok(())
    }

    #[test]
    fn guests_cannot_broadcast_even_with_a_moderator_row() {
        for actor in [USER, OWNER] {
            let guest = Actor {
                guest: true,
                ..actor
            };
            for kind in BROADCASTS {
                assert_eq!(SNAPSHOT.check_mentions(guest, broadcast(kind)), Err(Denied));
            }
            for body in ["(@ALL)!", "通知@Channel", "@one@HERE", "user@@here"] {
                assert_eq!(
                    SNAPSHOT.check_mentions(guest, Message { body, ..TEXT }),
                    Err(Denied)
                );
            }
            let ordinary = Message {
                body: "user@all.example @allison @here_now",
                ..TEXT
            };
            assert_eq!(SNAPSHOT.check_mentions(guest, ordinary), Ok(false));
        }
    }

    #[test]
    fn validate_policy_even_without_mentions() {
        for policy in [
            Policy {
                max_broadcast_members: 0,
                member_threshold: 0,
                ..POLICY
            },
            Policy {
                max_broadcast_members: MAX_ROSTER_ROWS + 1,
                ..POLICY
            },
            Policy {
                member_threshold: 4,
                ..POLICY
            },
            Policy {
                max_individual_mentions: 0,
                ..POLICY
            },
            Policy {
                max_individual_mentions: MAX_MENTIONS + 1,
                ..POLICY
            },
            Policy {
                cooldown_ms: 0,
                ..POLICY
            },
            Policy {
                cooldown_ms: MAX_COOLDOWN_MS + 1,
                ..POLICY
            },
        ] {
            let snapshot = ChannelSnapshot { policy, ..SNAPSHOT };
            assert_eq!(snapshot.check_mentions(OWNER, TEXT), Err(InvalidPolicy));
        }
    }

    #[test]
    fn scope_posting_and_complete_roster_are_required_even_for_plain_text() {
        for actor in [
            Actor { user_id: 0, ..USER },
            Actor {
                user_id: 303,
                ..USER
            },
            Actor {
                tenant_id: 9,
                ..USER
            },
        ] {
            assert_eq!(SNAPSHOT.check_mentions(actor, TEXT), Err(Denied));
        }
        for channel in [
            Channel {
                channel_id: 0,
                ..ROOM
            },
            Channel {
                channel_id: 7,
                ..ROOM
            },
            Channel {
                tenant_id: 9,
                ..ROOM
            },
        ] {
            assert_eq!(
                SNAPSHOT.check_mentions(USER, Message { channel, ..TEXT }),
                Err(Denied)
            );
            let rows = [
                MEMBER,
                Membership {
                    channel,
                    ..MODERATOR
                },
            ];
            let snapshot = ChannelSnapshot {
                members: &rows,
                ..SNAPSHOT
            };
            assert_eq!(snapshot.check_mentions(USER, TEXT), Err(InvalidRoster));
        }
        let rows = [
            MEMBER,
            Membership {
                can_post: false,
                ..MODERATOR
            },
        ];
        let snapshot = ChannelSnapshot {
            members: &rows,
            ..SNAPSHOT
        };
        assert_eq!(snapshot.check_mentions(OWNER, TEXT), Err(Denied));
        for rows in [
            [
                MEMBER,
                Membership {
                    role: Role::Moderator,
                    ..MEMBER
                },
            ],
            [MODERATOR, MEMBER],
            [
                Membership {
                    user_id: -1,
                    ..MEMBER
                },
                MODERATOR,
            ],
        ] {
            let snapshot = ChannelSnapshot {
                members: &rows,
                ..SNAPSHOT
            };
            assert_eq!(snapshot.check_mentions(USER, TEXT), Err(InvalidRoster));
        }
        for member_count in [0, 1, 3, usize::MAX] {
            let snapshot = ChannelSnapshot {
                member_count,
                ..SNAPSHOT
            };
            assert_eq!(snapshot.check_mentions(USER, TEXT), Err(InvalidRoster));
        }
    }

    #[test]
    fn roster_limit_includes_the_last_member_and_never_truncates() -> Result<(), PolicyError> {
        let limit = i64::try_from(MAX_ROSTER_ROWS).map_err(|_| InvalidRoster)?;
        let mut rows: Vec<_> = (1..=limit)
            .map(|user_id| Membership { user_id, ..MEMBER })
            .collect();
        let check = |members: &[Membership]| {
            let snapshot = ChannelSnapshot {
                members,
                member_count: members.len(),
                policy: Policy {
                    member_threshold: MAX_ROSTER_ROWS,
                    max_broadcast_members: MAX_ROSTER_ROWS,
                    ..POLICY
                },
                ..SNAPSHOT
            };
            snapshot.check_mentions(
                USER,
                Message {
                    mentions: &[limit],
                    ..broadcast("here")
                },
            )
        };
        assert_eq!(check(&rows), Ok(true));
        rows.push(Membership {
            user_id: limit + 1,
            ..MEMBER
        });
        assert_eq!(check(&rows), Err(InvalidRoster));
        Ok(())
    }

    #[test]
    fn bound_repeated_ids_and_visible_mentions_independently_and_hide_missing_targets() {
        let check = |body: &str, mentions: &[i64]| {
            SNAPSHOT.check_mentions(
                USER,
                Message {
                    body,
                    mentions,
                    ..TEXT
                },
            )
        };
        assert_eq!(check("@a @a @all", &[202, 202]), Ok(true));
        assert_eq!(check("@a @a @a", &[]), Err(TooManyMentions));
        assert_eq!(check("@all", &[202, 202, 202]), Err(TooManyMentions));
        for id in [0, -1, 987654321, i64::MAX] {
            assert_eq!(check("@here", &[202, id]), Err(Denied));
        }
        let guest = Actor {
            guest: true,
            ..USER
        };
        let snapshot = ChannelSnapshot {
            policy: Policy {
                max_individual_mentions: MAX_MENTIONS,
                ..POLICY
            },
            ..SNAPSHOT
        };
        let check_guest =
            |mentions: &[i64]| snapshot.check_mentions(guest, Message { mentions, ..TEXT });
        assert_eq!(check_guest(&[202; GUEST_MAX_MENTIONS]), Ok(false));
        assert_eq!(
            check_guest(&[202; GUEST_MAX_MENTIONS + 1]),
            Err(TooManyMentions)
        );
    }

    #[test]
    fn guest_mentions_obey_the_lower_of_channel_and_guest_limits() {
        let guest = Actor {
            guest: true,
            ..USER
        };
        let mut snapshot = SNAPSHOT;
        for (cap, limit) in [(1, 1), (MAX_MENTIONS, GUEST_MAX_MENTIONS)] {
            snapshot.policy.max_individual_mentions = cap;
            let body = "@人".repeat(limit);
            let ids = vec![OWNER.user_id; limit];
            let at_limit = Message {
                body: &body,
                mentions: &ids,
                ..TEXT
            };
            let extra_name = Message {
                body: &format!("{body}@人"),
                ..at_limit
            };
            let extra_id = Message {
                mentions: &vec![OWNER.user_id; limit + 1],
                ..at_limit
            };
            assert_eq!(snapshot.check_mentions(guest, at_limit), Ok(false));
            for message in [extra_name, extra_id] {
                assert_eq!(
                    snapshot.check_mentions(guest, message),
                    Err(TooManyMentions)
                );
            }
        }
    }

    #[test]
    fn line_breaks_and_tabs_preserve_broadcast_detection() {
        let check = |body: &str| SNAPSHOT.check_mentions(USER, Message { body, ..TEXT });
        for body in ["one\ntwo", "one\rtwo", "one\r\ntwo", "one\ttwo"] {
            assert_eq!(check(body), Ok(false));
        }
        for body in ["update\n@channel", "update\n@all", "update\r\n\t@here"] {
            assert_eq!(check(body), Ok(true));
        }
        assert_eq!(check("@channel\n@all"), Err(InvalidBroadcast));
    }

    #[test]
    fn malformed_or_conflicting_inputs_never_charge_a_cooldown() -> Result<(), PolicyError> {
        let mut guard = MentionFanoutGuard::default();
        let mut check = |message| guard.admit(OWNER, SNAPSHOT, message, 0);
        let oversized = "x".repeat(MAX_BODY_BYTES + 1);
        for body in [
            "x\0", "\u{b}", "\u{85}", "\u{061c}", "\u{200b}", "\u{200f}", "\u{2028}", "\u{2029}",
            "\u{202e}", "\u{2066}", "\u{2069}", "\u{feff}", &oversized,
        ] {
            assert_eq!(
                check(Message {
                    body,
                    ..broadcast("here")
                }),
                Err(InvalidBody)
            );
        }
        for kind in [
            "",
            "ALL",
            "@here",
            "channel ",
            "all\u{202e}",
            "here\n",
            "everyone",
        ] {
            assert_eq!(check(broadcast(kind)), Err(InvalidBroadcast));
        }
        for body in ["@here @here", "@all @channel", "@channel"] {
            assert_eq!(
                check(Message {
                    body,
                    ..broadcast("here")
                }),
                Err(InvalidBroadcast)
            );
        }
        check(Message {
            body: "@Here",
            ..broadcast("here")
        })
    }

    fn in_room(
        guard: &mut MentionFanoutGuard,
        channel: Channel,
        cooldown_ms: u64,
        now_ms: u64,
    ) -> Result<(), PolicyError> {
        let members = [Membership { channel, ..MEMBER }];
        let snapshot = ChannelSnapshot {
            channel,
            policy: Policy {
                cooldown_ms,
                ..POLICY
            },
            member_count: 1,
            members: &members,
        };
        guard.admit(
            Actor {
                tenant_id: channel.tenant_id,
                ..USER
            },
            snapshot,
            Message {
                channel,
                ..broadcast("channel")
            },
            now_ms,
        )
    }

    #[test]
    fn cooldown_is_shared_across_actors_and_kinds_but_isolated_by_tenant_and_room(
    ) -> Result<(), PolicyError> {
        let mut guard = MentionFanoutGuard::default();
        guard.admit(
            USER,
            SNAPSHOT,
            Message {
                body: "@here",
                ..TEXT
            },
            10,
        )?;
        in_room(
            &mut guard,
            Channel {
                tenant_id: 3,
                ..ROOM
            },
            50,
            10,
        )?;
        in_room(
            &mut guard,
            Channel {
                channel_id: 3,
                ..ROOM
            },
            50,
            10,
        )?;
        guard.admit(
            USER,
            SNAPSHOT,
            Message {
                mentions: &[202],
                ..TEXT
            },
            11,
        )?;
        assert_eq!(
            guard.admit(OWNER, SNAPSHOT, broadcast("all"), 109),
            Err(Cooldown { retry_after_ms: 1 })
        );
        assert_eq!(guard.admit(USER, SNAPSHOT, TEXT, 108), Err(InvalidTime));
        assert_eq!(
            guard.admit(OWNER, SNAPSHOT, broadcast("channel"), u64::MAX),
            Err(InvalidTime)
        );
        guard.admit(OWNER, SNAPSHOT, broadcast("channel"), 110)?;
        assert_eq!(
            guard.admit(USER, SNAPSHOT, broadcast("here"), 110),
            Err(Cooldown {
                retry_after_ms: 100
            })
        );
        Ok(())
    }

    #[test]
    fn full_guard_reclaims_only_expired_channels_in_deadline_order() -> Result<(), PolicyError> {
        let mut guard = MentionFanoutGuard::default();
        let count = i64::try_from(MAX_TRACKED_CHANNELS).map_err(|_| AtCapacity)?;
        for channel_id in 1..=count {
            let interval = if channel_id == count { 10 } else { 100 };
            in_room(&mut guard, Channel { channel_id, ..ROOM }, interval, 0)?;
        }
        let new_room = Channel {
            channel_id: count + 1,
            ..ROOM
        };
        assert_eq!(in_room(&mut guard, new_room, 100, 9), Err(AtCapacity));
        in_room(&mut guard, new_room, 100, 10)?;
        assert_eq!(
            in_room(&mut guard, ROOM, 1, 10),
            Err(Cooldown { retry_after_ms: 90 })
        );
        assert_eq!(guard.expirations.len(), MAX_TRACKED_CHANNELS);
        in_room(&mut guard, ROOM, 100, 110)?;
        assert_eq!(guard.expirations.len(), 1);
        assert_eq!(guard.deadlines.len(), 1);
        Ok(())
    }
}
