//! Process-local admission for text sends. Share one guard across sessions and
//! channels, and sample a server monotonic millisecond clock under the same lock.
//! Supply the verified actor and current effective membership (including guest
//! posting policy). The reducer still owns durable quotas and recipient checks.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::{Actor, Channel, Membership, Role};
use std::collections::{BTreeMap, BTreeSet};

/// Match the Chat send reducer's UTF-8 ceiling.
pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_LINES: usize = 256;
pub const MAX_MENTIONS: usize = 32;
pub const GUEST_MAX_BODY_BYTES: usize = 4_096;
pub const GUEST_MAX_LINES: usize = 32;
pub const GUEST_MAX_MENTIONS: usize = 4;

/// Total live user and channel buckets across tenants.
pub const MAX_BUCKETS: usize = 8_192;

// Express each token as the time to refill it. All buckets refill from empty
// in ten seconds, so a change in guest status preserves the fraction spent.
const REFILL_MS: u64 = 10_000;
const USER_COST_MS: u64 = 1_000; // burst 10, sustained 60/min
const GUEST_COST_MS: u64 = 5_000; // burst 2, sustained 12/min
const CHANNEL_COST_MS: u64 = 200; // burst 50, sustained 300/min

pub struct Message<'a> {
    pub channel: Channel,
    /// Validated UTF-8 from the decoded send command.
    pub body: &'a str,
    pub mentions: &'a [i64],
    /// Exact wire value, independent of visible text.
    pub broadcast: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    Denied,
    InvalidBody,
    TooManyLines,
    InvalidMention,
    TooManyMentions,
    InvalidTime,
    AtCapacity,
    RateLimited { retry_after_ms: u64 },
}

impl Message<'_> {
    fn validate(&self, actor: Actor, membership: Option<Membership>) -> Result<(), PolicyError> {
        let member = membership.ok_or(PolicyError::Denied)?;
        if actor.tenant_id <= 0
            || actor.user_id <= 0
            || self.channel.channel_id <= 0
            || actor.tenant_id != self.channel.tenant_id
            || member.channel != self.channel
            || member.user_id != actor.user_id
            || !member.can_post
        {
            return Err(PolicyError::Denied);
        }
        let can_broadcast = !actor.guest && member.role == Role::Moderator;
        match self.broadcast {
            None => {}
            Some("all" | "channel") if can_broadcast => {}
            Some(_) => return Err(PolicyError::Denied),
        }
        let (bytes, lines, mentions) = if actor.guest {
            (GUEST_MAX_BODY_BYTES, GUEST_MAX_LINES, GUEST_MAX_MENTIONS)
        } else {
            (MAX_BODY_BYTES, MAX_LINES, MAX_MENTIONS)
        };
        // Bound both inputs before scanning either. Repeated IDs also cost a slot.
        if self.body.len() > bytes {
            return Err(PolicyError::InvalidBody);
        }
        if self.mentions.len() > mentions {
            return Err(PolicyError::TooManyMentions);
        }
        if self.mentions.iter().any(|&id| id <= 0) {
            return Err(PolicyError::InvalidMention);
        }
        validate_lines(self.body, lines)?;
        validate_mentions(self.body, mentions, can_broadcast)
    }
}

fn validate_lines(body: &str, limit: usize) -> Result<(), PolicyError> {
    if body.trim().is_empty() {
        return Err(PolicyError::InvalidBody);
    }
    // Count a trailing break as another line and CRLF as a single break.
    let mut lines = 1_usize;
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                chars.next_if_eq(&'\n');
            }
            '\n' | '\u{85}' | '\u{2028}' | '\u{2029}' => {}
            '\t' => continue,
            _ if ch.is_control() => return Err(PolicyError::InvalidBody),
            _ => continue,
        }
        lines = lines.checked_add(1).ok_or(PolicyError::TooManyLines)?;
        if lines > limit {
            return Err(PolicyError::TooManyLines);
        }
    }
    Ok(())
}

// Cap visible tokens independently of the ID list. A selected mention normally
// appears in both. Only treat a single @ after an ASCII prefix as email.
// A mention can immediately follow text in scripts without word spaces.
fn validate_mentions(body: &str, limit: usize, can_broadcast: bool) -> Result<(), PolicyError> {
    let mut remaining = limit;
    for token in body.split(|c: char| c != '@' && c != '_' && !c.is_alphanumeric()) {
        let Some((prefix, names)) = token.split_once('@') else {
            continue;
        };
        if !prefix.is_empty() && prefix.is_ascii() && !names.contains('@') {
            continue;
        }
        for name in names.split('@').filter(|name| !name.is_empty()) {
            if !can_broadcast
                && (name.eq_ignore_ascii_case("all")
                    || name.eq_ignore_ascii_case("channel")
                    || name.eq_ignore_ascii_case("here"))
            {
                return Err(PolicyError::Denied);
            }
            remaining = remaining
                .checked_sub(1)
                .ok_or(PolicyError::TooManyMentions)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Key {
    User(i64, i64),
    Channel(i64, i64),
}

/// A bucket stores the instant it will be full again. The ordered index holds
/// exactly one entry per live key, even under repeated sends to a hot channel.
#[derive(Default)]
pub struct MessageRateGuard {
    full_at: BTreeMap<Key, u64>,
    expirations: BTreeSet<(u64, Key)>,
    last_ms: u64,
}

impl MessageRateGuard {
    /// Charge both buckets on admission, even if a subsequent write fails.
    /// Rejections spend no tokens. The retry delay assumes no intervening sends.
    pub fn admit(
        &mut self,
        actor: Actor,
        membership: Option<Membership>,
        message: Message<'_>,
        now_ms: u64,
    ) -> Result<(), PolicyError> {
        message.validate(actor, membership)?;
        if now_ms < self.last_ms {
            return Err(PolicyError::InvalidTime);
        }
        let limit = now_ms
            .checked_add(REFILL_MS)
            .ok_or(PolicyError::InvalidTime)?;
        self.last_ms = now_ms;
        while let Some(&(until, key)) = self.expirations.first() {
            if until > now_ms {
                break;
            }
            self.expirations.pop_first();
            self.full_at.remove(&key);
        }

        let user = Key::User(actor.tenant_id, actor.user_id);
        let channel = Key::Channel(actor.tenant_id, message.channel.channel_id);
        let user_cost = if actor.guest {
            GUEST_COST_MS
        } else {
            USER_COST_MS
        };
        // Compare costs with available credit before adding them to absolute
        // deadlines. A rejected send could otherwise overflow a valid clock.
        let user_start = self.full_at.get(&user).copied().unwrap_or(now_ms);
        let channel_start = self.full_at.get(&channel).copied().unwrap_or(now_ms);
        let user_credit = limit.saturating_sub(user_start);
        let channel_credit = limit.saturating_sub(channel_start);
        let retry_after_ms = user_cost
            .saturating_sub(user_credit)
            .max(CHANNEL_COST_MS.saturating_sub(channel_credit));
        if retry_after_ms > 0 {
            return Err(PolicyError::RateLimited { retry_after_ms });
        }
        let user_until = user_start
            .checked_add(user_cost)
            .ok_or(PolicyError::InvalidTime)?;
        let channel_until = channel_start
            .checked_add(CHANNEL_COST_MS)
            .ok_or(PolicyError::InvalidTime)?;
        let new_keys = [user, channel]
            .iter()
            .filter(|key| !self.full_at.contains_key(key))
            .count();
        if new_keys > MAX_BUCKETS.saturating_sub(self.full_at.len()) {
            return Err(PolicyError::AtCapacity);
        }
        for (key, until) in [(user, user_until), (channel, channel_until)] {
            if let Some(old) = self.full_at.insert(key, until) {
                self.expirations.remove(&(old, key));
            }
            self.expirations.insert((until, key));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PolicyError::*;

    const USER: Actor = Actor {
        tenant_id: 1,
        user_id: 2,
        guest: false,
    };
    const GUEST: Actor = Actor {
        guest: true,
        ..USER
    };
    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 3,
    };
    const MEMBER: Membership = Membership {
        channel: CHANNEL,
        user_id: USER.user_id,
        role: Role::Member,
        can_post: true,
    };
    const MODERATOR: Membership = Membership {
        role: Role::Moderator,
        ..MEMBER
    };
    const TEXT: Message<'static> = Message {
        channel: CHANNEL,
        body: "hello",
        mentions: &[],
        broadcast: None,
    };

    fn send(
        guard: &mut MessageRateGuard,
        actor: Actor,
        channel_id: i64,
        now_ms: u64,
    ) -> Result<(), PolicyError> {
        let channel = Channel {
            tenant_id: actor.tenant_id,
            channel_id,
        };
        let member = Membership {
            channel,
            user_id: actor.user_id,
            ..MEMBER
        };
        guard.admit(actor, Some(member), Message { channel, ..TEXT }, now_ms)
    }

    #[test]
    fn requires_current_posting_authority_for_exact_actor_and_channel() {
        let mut guard = MessageRateGuard::default();
        for member in [
            None,
            Some(Membership {
                can_post: false,
                ..MODERATOR
            }),
            Some(Membership {
                user_id: 5,
                ..MEMBER
            }),
            Some(Membership {
                channel: Channel {
                    channel_id: 5,
                    ..CHANNEL
                },
                ..MEMBER
            }),
            Some(Membership {
                channel: Channel {
                    tenant_id: 5,
                    ..CHANNEL
                },
                ..MEMBER
            }),
        ] {
            for actor in [USER, GUEST] {
                assert_eq!(guard.admit(actor, member, TEXT, 0), Err(Denied));
            }
        }
        assert_eq!(
            guard.admit(
                Actor {
                    tenant_id: 5,
                    ..USER
                },
                Some(MEMBER),
                TEXT,
                0
            ),
            Err(Denied)
        );
        assert_eq!(
            send(
                &mut guard,
                Actor {
                    tenant_id: 0,
                    ..USER
                },
                3,
                0
            ),
            Err(Denied)
        );
        assert_eq!(
            send(
                &mut guard,
                Actor {
                    user_id: -1,
                    ..USER
                },
                3,
                0
            ),
            Err(Denied)
        );
        assert_eq!(send(&mut guard, USER, 0, 0), Err(Denied));
        assert!(guard.full_at.is_empty());
    }

    #[test]
    fn byte_and_logical_line_boundaries_include_guests_and_trailing_breaks() {
        for (actor, bytes, lines) in [
            (USER, MAX_BODY_BYTES, MAX_LINES),
            (GUEST, GUEST_MAX_BODY_BYTES, GUEST_MAX_LINES),
        ] {
            let check = |body: &str| Message { body, ..TEXT }.validate(actor, Some(MEMBER));
            let mut body = "é".repeat(bytes / 2);
            assert_eq!(check(&body), Ok(()));
            body.push('x');
            assert_eq!(check(&body), Err(InvalidBody));
            for invalid in ["", " \t\n", "\u{3000}", "a\0b", "x\u{1b}"] {
                assert_eq!(check(invalid), Err(InvalidBody));
            }
            for separator in ["\n", "\r", "\r\n", "\u{85}", "\u{2028}", "\u{2029}"] {
                let mut body = format!("x{}", separator.repeat(lines - 1));
                assert_eq!(check(&body), Ok(()));
                body.push_str(separator);
                assert_eq!(check(&body), Err(TooManyLines));
            }
        }
    }

    #[test]
    fn bound_visible_mentions_and_ids_independently_even_with_duplicates() {
        for (actor, limit) in [(USER, MAX_MENTIONS), (GUEST, GUEST_MAX_MENTIONS)] {
            let check = |body: &str, mentions: &[i64]| {
                Message {
                    body,
                    mentions,
                    ..TEXT
                }
                .validate(actor, Some(MEMBER))
            };
            let body = "@人 ".repeat(limit);
            assert_eq!(check(&body, &vec![7; limit]), Ok(()));
            assert_eq!(check("hello", &vec![7; limit + 1]), Err(TooManyMentions));
            assert_eq!(check(&format!("{body}@extra"), &[]), Err(TooManyMentions));
            assert_eq!(check("@one", &[7, 0]), Err(InvalidMention));
            assert_eq!(check("@one", &[-1]), Err(InvalidMention));
        }
    }

    #[test]
    fn only_non_guest_moderators_can_broadcast_in_text_or_metadata() {
        for message in [
            Message {
                broadcast: Some("all"),
                ..TEXT
            },
            Message {
                broadcast: Some("channel"),
                ..TEXT
            },
            Message {
                body: "(@ALL),",
                ..TEXT
            },
            Message {
                body: "hello\n@Channel!",
                ..TEXT
            },
            Message {
                body: "@one@HeRe!",
                ..TEXT
            },
            Message {
                body: "@one@all",
                ..TEXT
            },
            Message {
                body: "user@@channel",
                ..TEXT
            },
            Message {
                body: "请通知@all",
                ..TEXT
            },
            Message {
                body: "連絡@Channel!",
                ..TEXT
            },
        ] {
            assert_eq!(message.validate(USER, Some(MEMBER)), Err(Denied));
            assert_eq!(message.validate(GUEST, Some(MODERATOR)), Err(Denied));
            assert_eq!(message.validate(USER, Some(MODERATOR)), Ok(()));
        }
        for value in ["", "ALL", "@all", "channel ", "everyone"] {
            let message = Message {
                broadcast: Some(value),
                ..TEXT
            };
            assert_eq!(message.validate(USER, Some(MODERATOR)), Err(Denied));
        }
        let ordinary = Message {
            body: "user@all.example @allison @channel_ops @here_now",
            ..TEXT
        };
        assert_eq!(ordinary.validate(USER, Some(MEMBER)), Ok(()));
    }

    #[test]
    fn invalid_content_spends_no_credit_and_tenants_have_independent_users(
    ) -> Result<(), PolicyError> {
        let mut guard = MessageRateGuard::default();
        for body in ["", "x\0", "@all"] {
            assert!(guard
                .admit(GUEST, Some(MEMBER), Message { body, ..TEXT }, 0)
                .is_err());
        }
        assert!(guard.full_at.is_empty());
        send(&mut guard, GUEST, 3, 0)?;
        send(&mut guard, GUEST, 3, 0)?;
        let other = Actor {
            tenant_id: 2,
            ..GUEST
        };
        send(&mut guard, other, 3, 0)?;
        assert_eq!(guard.full_at.len(), 4);
        Ok(())
    }

    #[test]
    fn user_burst_spans_channels_and_retains_partial_refills() -> Result<(), PolicyError> {
        let mut guard = MessageRateGuard::default();
        for channel in 1..=10 {
            send(&mut guard, USER, channel, 0)?;
        }
        assert_eq!(
            send(&mut guard, USER, 11, 0),
            Err(RateLimited {
                retry_after_ms: 1_000
            })
        );
        assert!(!guard.full_at.contains_key(&Key::Channel(1, 11)));
        assert_eq!(
            send(&mut guard, USER, 11, 999),
            Err(RateLimited { retry_after_ms: 1 })
        );
        send(&mut guard, USER, 11, 1_001)?;
        assert_eq!(
            send(&mut guard, USER, 11, 1_001),
            Err(RateLimited {
                retry_after_ms: 999
            })
        );
        send(&mut guard, USER, 11, 2_000)
    }

    #[test]
    fn guest_does_not_get_a_fresh_bucket_on_role_change() -> Result<(), PolicyError> {
        let mut guard = MessageRateGuard::default();
        send(&mut guard, GUEST, 1, 0)?;
        send(&mut guard, GUEST, 1, 0)?;
        assert_eq!(
            send(&mut guard, GUEST, 2, 0),
            Err(RateLimited {
                retry_after_ms: 5_000
            })
        );
        assert_eq!(
            send(&mut guard, USER, 1, 0),
            Err(RateLimited {
                retry_after_ms: 1_000
            })
        );
        send(&mut guard, USER, 1, 1_000)?;
        assert_eq!(
            send(&mut guard, GUEST, 1, 5_999),
            Err(RateLimited { retry_after_ms: 1 })
        );
        send(&mut guard, GUEST, 1, 6_000)
    }

    #[test]
    fn channel_flood_does_not_charge_rejected_users() -> Result<(), PolicyError> {
        let mut guard = MessageRateGuard::default();
        for user_id in 1..=50 {
            send(&mut guard, Actor { user_id, ..USER }, 3, 0)?;
        }
        let next = Actor {
            user_id: 51,
            ..USER
        };
        assert_eq!(
            send(&mut guard, next, 3, 0),
            Err(RateLimited {
                retry_after_ms: 200
            })
        );
        assert!(!guard.full_at.contains_key(&Key::User(1, 51)));
        send(
            &mut guard,
            Actor {
                tenant_id: 2,
                ..USER
            },
            3,
            0,
        )?;
        for _ in 0..10 {
            send(&mut guard, next, 4, 0)?;
        }
        assert_eq!(
            send(&mut guard, next, 3, 0),
            Err(RateLimited {
                retry_after_ms: 1_000
            })
        );
        send(&mut guard, USER, 3, 200)?;
        assert_eq!(
            send(&mut guard, USER, 3, 200),
            Err(RateLimited {
                retry_after_ms: 200
            })
        );
        Ok(())
    }

    #[test]
    fn regressed_and_overflowing_clocks_cannot_mint_credit() -> Result<(), PolicyError> {
        let mut guard = MessageRateGuard::default();
        send(&mut guard, GUEST, 3, 100)?;
        send(&mut guard, GUEST, 3, 100)?;
        assert_eq!(
            send(&mut guard, GUEST, 3, 101),
            Err(RateLimited {
                retry_after_ms: 4_999
            })
        );
        assert_eq!(send(&mut guard, USER, 4, 100), Err(InvalidTime));
        assert_eq!(send(&mut guard, USER, 4, u64::MAX), Err(InvalidTime));
        assert_eq!(
            send(&mut guard, GUEST, 3, 5_099),
            Err(RateLimited { retry_after_ms: 1 })
        );
        send(&mut guard, GUEST, 3, 5_100)?;
        let last = u64::MAX - REFILL_MS;
        send(&mut guard, GUEST, 3, last)?;
        send(&mut guard, GUEST, 3, last)?;
        assert_eq!(
            send(&mut guard, GUEST, 3, last),
            Err(RateLimited {
                retry_after_ms: GUEST_COST_MS
            })
        );
        Ok(())
    }

    #[test]
    fn full_store_reclaims_only_refilled_buckets() -> Result<(), PolicyError> {
        let mut guard = MessageRateGuard::default();
        for id in 1..=i64::try_from(MAX_BUCKETS / 2).map_err(|_| AtCapacity)? {
            send(
                &mut guard,
                Actor {
                    user_id: id,
                    ..USER
                },
                id,
                0,
            )?;
        }
        send(&mut guard, USER, 2, 0)?;
        assert_eq!(guard.full_at.len(), MAX_BUCKETS);
        assert_eq!(guard.expirations.len(), MAX_BUCKETS);
        assert_eq!(send(&mut guard, USER, 9_000, 199), Err(AtCapacity));
        send(&mut guard, USER, 9_000, 200)?;
        assert_eq!(guard.full_at.get(&Key::User(1, 2)), Some(&3_000));
        send(&mut guard, USER, 3, REFILL_MS)?;
        assert_eq!(guard.full_at.len(), 2);
        assert_eq!(guard.expirations.len(), 2);
        Ok(())
    }
}
