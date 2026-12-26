//! Local slash-command admission at the point of bot dispatch. Use one guard
//! across sessions, channels and bots with a server monotonic millisecond clock.
//! Serialize admission and handoff with revocation. Supply fresh server grants
//! and only the target channel's enabled commands. An empty list disables all.
//! Only the command line comes from the message. Never log it or its arguments.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::{Actor, Channel, Membership, Role};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

pub const MAX_COMMANDS: usize = 64;
/// Excludes the slash.
pub const MAX_NAME_BYTES: usize = 32;
pub const MAX_ARGUMENT_BYTES: usize = 1_024;

pub const WINDOW_MS: u64 = 60_000;
pub const USER_LIMIT: usize = 10;
pub const CHANNEL_LIMIT: usize = 60;
/// Across all tenants. Reject new admissions before evicting any live charge.
pub const MAX_LIVE_CHARGES: usize = 4_096;
/// A single tenant may occupy at most a quarter of the shared guard.
pub const MAX_TENANT_LIVE_CHARGES: usize = MAX_LIVE_CHARGES / 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidCommand,
    InvalidArguments,
    InvalidPolicy,
    UserLimit,
    ChannelLimit,
    AtCapacity,
    InvalidTime,
    InvalidState,
}

/// Verified principal and current Chat entitlement. Omit membership for
/// unknown, revoked or departed users, even when the actor is an administrator.
#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub actor: Actor,
    pub chat_entitled: bool,
    pub membership: Option<Membership>,
}

impl Access {
    fn role(self, channel: Channel) -> Result<Role, Denial> {
        let member = self.membership.ok_or(Denial::Forbidden)?;
        if self.actor.guest
            || !self.chat_entitled
            || !member.can_post
            || self.actor.user_id <= 0
            || self.actor.user_id != member.user_id
            || self.actor.tenant_id <= 0
            || self.actor.tenant_id != channel.tenant_id
            || channel.channel_id <= 0
            || member.channel != channel
        {
            return Err(Denial::Forbidden);
        }
        Ok(member.role)
    }
}

/// A live bot installation grant for one exact command in one channel.
#[derive(Clone, Copy)]
pub struct Command<'a> {
    pub channel: Channel,
    pub bot_id: i64,
    /// ASCII name matching `[a-z][a-z0-9_-]{0,31}` without the leading slash.
    pub name: &'a str,
    pub required_role: Role,
}

/// Only server metadata, including the configured name. Denials carry only
/// a reason code. Neither path records argument content, length or digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit<'a> {
    pub channel: Channel,
    pub user_id: i64,
    pub bot_id: i64,
    pub command: &'a str,
}

pub struct Dispatch<'a> {
    audit: Audit<'a>,
    arguments: &'a str,
}

impl fmt::Debug for Dispatch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.audit.fmt(f)
    }
}

impl<'a> Dispatch<'a> {
    pub fn audit(&self) -> Audit<'a> {
        self.audit
    }

    /// Pass as opaque text to the selected bot. Never evaluate as a shell
    /// command or parse the original line again.
    pub fn arguments(&self) -> &str {
        self.arguments
    }
}

fn valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn parse(line: &str) -> Result<(&str, &str), Denial> {
    let rest = line.strip_prefix('/').ok_or(Denial::InvalidCommand)?;
    // Bound the separator search even for arbitrarily long, space-free input.
    if rest
        .as_bytes()
        .get(..=MAX_NAME_BYTES)
        .is_some_and(|prefix| !prefix.contains(&b' '))
    {
        return Err(Denial::InvalidCommand);
    }
    let (name, args) = rest.split_once(' ').unwrap_or((rest, ""));
    if !valid_name(name) {
        return Err(Denial::InvalidCommand);
    }
    if args.len() > MAX_ARGUMENT_BYTES {
        return Err(Denial::InvalidArguments);
    }
    // Reject the entire input before any trimming or normalization. Include
    // Unicode line separators, directional marks, overrides and isolates.
    if args.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )
    }) {
        return Err(Denial::InvalidArguments);
    }
    Ok((name, args))
}

fn resolve<'a>(
    channel: Channel,
    role: Role,
    commands: &[Command<'a>],
    name: &str,
) -> Result<Command<'a>, Denial> {
    if commands.len() > MAX_COMMANDS {
        return Err(Denial::InvalidPolicy);
    }
    let mut selected = None;
    let mut names = HashSet::with_capacity(commands.len());
    for command in commands {
        if command.channel != channel
            || command.bot_id <= 0
            || !valid_name(command.name)
            || !names.insert(command.name)
        {
            return Err(Denial::InvalidPolicy);
        }
        if command.name == name {
            selected = Some(*command);
        }
    }
    let command = selected.ok_or(Denial::Forbidden)?;
    match (role, command.required_role) {
        (Role::Member, Role::Moderator) => Err(Denial::Forbidden),
        (Role::Member, Role::Member) | (Role::Moderator, Role::Member | Role::Moderator) => {
            Ok(command)
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Scope {
    User(i64, i64),
    Channel(i64, i64),
    Tenant(i64),
}

struct Charge {
    expires_ms: u64,
    scopes: [Scope; 3],
}

/// One expiry per admission covers the user, channel and tenant counters.
/// A user's budget follows them across channels within their tenant.
#[derive(Default)]
pub struct SlashCommandGuard {
    counts: HashMap<Scope, usize>,
    charges: VecDeque<Charge>,
    last_ms: u64,
}

impl SlashCommandGuard {
    /// Admit a single line of the form "/name" or "/name arguments".
    /// A successful admission charges all scopes even if the bot later fails.
    pub fn admit<'a>(
        &mut self,
        access: Access,
        channel: Channel,
        commands: &[Command<'a>],
        line: &'a str,
        now_ms: u64,
    ) -> Result<Dispatch<'a>, Denial> {
        let role = access.role(channel)?;
        let (name, arguments) = parse(line)?;
        let command = resolve(channel, role, commands, name)?;
        let user_id = access.actor.user_id;
        self.charge(channel, user_id, now_ms)?;
        Ok(Dispatch {
            audit: Audit {
                channel,
                user_id,
                bot_id: command.bot_id,
                command: command.name,
            },
            arguments,
        })
    }

    fn charge(&mut self, channel: Channel, user_id: i64, now_ms: u64) -> Result<(), Denial> {
        let expires_ms = now_ms.checked_add(WINDOW_MS).ok_or(Denial::InvalidTime)?;
        if now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        self.last_ms = now_ms;
        while let Some(expired) = self.charges.front().filter(|c| c.expires_ms <= now_ms) {
            for scope in expired.scopes {
                let count = self.counts.get_mut(&scope).ok_or(Denial::InvalidState)?;
                *count = count.checked_sub(1).ok_or(Denial::InvalidState)?;
                if *count == 0 {
                    self.counts.remove(&scope);
                }
            }
            self.charges.pop_front();
        }

        let user = Scope::User(channel.tenant_id, user_id);
        let room = Scope::Channel(channel.tenant_id, channel.channel_id);
        let tenant = Scope::Tenant(channel.tenant_id);
        let next = |key, limit, denial| {
            self.counts
                .get(&key)
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .filter(|&n| n <= limit)
                .ok_or(denial)
        };
        let user_count = next(user, USER_LIMIT, Denial::UserLimit)?;
        let room_count = next(room, CHANNEL_LIMIT, Denial::ChannelLimit)?;
        let tenant_count = next(tenant, MAX_TENANT_LIVE_CHARGES, Denial::AtCapacity)?;
        if self.charges.len() >= MAX_LIVE_CHARGES {
            return Err(Denial::AtCapacity);
        }
        // Finish all fallible work before charging any scope.
        let scopes = [user, room, tenant];
        self.charges
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        self.counts
            .try_reserve(scopes.len())
            .map_err(|_| Denial::AtCapacity)?;
        self.counts.insert(user, user_count);
        self.counts.insert(room, room_count);
        self.counts.insert(tenant, tenant_count);
        self.charges.push_back(Charge { expires_ms, scopes });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    const HELP: Command<'static> = Command {
        channel: ROOM,
        bot_id: 4,
        name: "help",
        required_role: Role::Member,
    };
    const ADMIN: Command<'static> = Command {
        name: "manage_v2",
        bot_id: 5,
        required_role: Role::Moderator,
        ..HELP
    };

    fn access(channel: Channel, user_id: i64, role: Role) -> Access {
        Access {
            actor: Actor {
                tenant_id: channel.tenant_id,
                user_id,
                guest: false,
            },
            chat_entitled: true,
            membership: Some(Membership {
                channel,
                user_id,
                role,
                can_post: true,
            }),
        }
    }

    #[test]
    fn dispatch_routes_to_the_granted_bot_and_only_metadata_is_debuggable() {
        let mut guard = SlashCommandGuard::default();
        let caller = access(ROOM, 3, Role::Moderator);
        let commands = [HELP, ADMIN];
        let line = "/manage_v2  private-input 您好  ";
        let dispatch = guard.admit(caller, ROOM, &commands, line, 1).unwrap();
        assert_eq!(dispatch.arguments(), " private-input 您好  ");
        let audit = Audit {
            channel: ROOM,
            user_id: 3,
            bot_id: 5,
            command: "manage_v2",
        };
        assert_eq!(dispatch.audit(), audit);
        let empty = guard
            .admit(caller, ROOM, &commands, "/manage_v2", 2)
            .unwrap();
        assert_eq!(empty.arguments(), "");
        assert_eq!(dispatch.audit(), empty.audit());
        assert_eq!(format!("{dispatch:?}"), format!("{audit:?}"));
        assert_eq!(format!("{dispatch:#?}"), format!("{empty:#?}"));

        for denied in ["/private-input", "/help private-input\n", "private-input"] {
            let result = guard.admit(caller, ROOM, &commands, denied, 3);
            assert!(result.is_err());
            assert!(!format!("{result:#?}").contains("private-input"));
        }
    }

    #[test]
    fn requires_live_posting_membership_for_the_exact_actor_and_channel() {
        let mut guard = SlashCommandGuard::default();
        let caller = access(ROOM, 3, Role::Moderator);
        let member = caller.membership.unwrap();
        let with_member = |row| Access {
            membership: Some(row),
            ..caller
        };
        for invalid in [
            Access {
                actor: Actor {
                    guest: true,
                    ..caller.actor
                },
                ..caller
            },
            Access {
                chat_entitled: false,
                ..caller
            },
            Access {
                membership: None,
                ..caller
            },
            with_member(Membership {
                can_post: false,
                ..member
            }),
            Access {
                actor: Actor {
                    tenant_id: 2,
                    ..caller.actor
                },
                ..caller
            },
            with_member(Membership {
                user_id: 4,
                ..member
            }),
            with_member(Membership {
                channel: OTHER_ROOM,
                ..member
            }),
            with_member(Membership {
                channel: OTHER_TENANT,
                ..member
            }),
            access(ROOM, 0, Role::Member),
            access(ROOM, -1, Role::Member),
        ] {
            assert_eq!(
                guard.admit(invalid, ROOM, &[HELP], "/help", 0).unwrap_err(),
                Denial::Forbidden
            );
        }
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
            assert_eq!(send(&mut guard, channel, 3, 0), Err(Denial::Forbidden));
        }
        assert!(guard.charges.is_empty());
    }

    #[test]
    fn no_implicit_commands_or_role_escalation() {
        let mut guard = SlashCommandGuard::default();
        let caller = access(ROOM, 3, Role::Member);
        for (commands, line) in [
            (&[] as &[Command<'_>], "/help"),
            (&[HELP], "/help-more"),
            (&[HELP], "/unknown"),
            (&[HELP, ADMIN], "/manage_v2"),
        ] {
            assert_eq!(
                guard.admit(caller, ROOM, commands, line, 0).unwrap_err(),
                Denial::Forbidden
            );
        }
        assert!(guard.charges.is_empty());
        assert!(guard
            .admit(caller, ROOM, &[HELP, ADMIN], "/help", 0)
            .is_ok());
    }

    #[test]
    fn refuses_ambiguous_malformed_or_out_of_scope_installations() {
        let mut guard = SlashCommandGuard::default();
        let caller = access(ROOM, 3, Role::Member);
        for invalid in [
            HELP,
            Command {
                name: "help",
                ..ADMIN
            },
            Command {
                channel: OTHER_ROOM,
                ..ADMIN
            },
            Command {
                channel: OTHER_TENANT,
                ..ADMIN
            },
            Command { bot_id: 0, ..ADMIN },
            Command {
                name: "BAD",
                ..ADMIN
            },
            Command {
                name: "bad name",
                ..ADMIN
            },
        ] {
            for list in [[HELP, invalid], [invalid, HELP]] {
                assert_eq!(
                    guard.admit(caller, ROOM, &list, "/help", 0).unwrap_err(),
                    Denial::InvalidPolicy
                );
            }
        }
        let unrelated_duplicate = [ADMIN, HELP, Command { bot_id: 6, ..ADMIN }];
        assert_eq!(
            guard
                .admit(caller, ROOM, &unrelated_duplicate, "/help", 0)
                .unwrap_err(),
            Denial::InvalidPolicy
        );
        let oversized = [ADMIN; MAX_COMMANDS + 1];
        assert_eq!(
            guard
                .admit(caller, ROOM, &oversized, "/help", 0)
                .unwrap_err(),
            Denial::InvalidPolicy
        );
        assert!(guard.charges.is_empty());
    }

    #[test]
    fn enforces_exact_ascii_grammar_and_utf8_byte_limits() {
        for line in [
            "",
            "/",
            "help",
            " /help",
            "/ help",
            "//help",
            "/Help",
            "/1help",
            "/h\u{0435}lp",
            "/help\targ",
            "/help\n",
            "/help@bot",
            "/help/extra",
            "/help\u{202e}",
            &format!("/{}", "x".repeat(MAX_NAME_BYTES + 1)),
        ] {
            assert_eq!(parse(line), Err(Denial::InvalidCommand));
        }
        let name = "a".repeat(MAX_NAME_BYTES);
        let args = "é".repeat(MAX_ARGUMENT_BYTES / 2);
        let line = format!("/{name} {args}");
        assert_eq!(parse(&line), Ok((name.as_str(), args.as_str())));
        assert_eq!(parse(&format!("{line}x")), Err(Denial::InvalidArguments));
        assert_eq!(
            parse(&format!("/Help {args}x")),
            Err(Denial::InvalidCommand)
        );
        assert_eq!(
            parse(&format!("/help {args}x")),
            Err(Denial::InvalidArguments)
        );
        assert_eq!(parse("/my-bot_2 مرحبا"), Ok(("my-bot_2", "مرحبا")));
    }

    #[test]
    fn rejects_controls_and_bidi_even_at_the_argument_edges() {
        let mut guard = SlashCommandGuard::default();
        let caller = access(ROOM, 3, Role::Member);
        let forbidden = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{061c}', '\u{200b}', '\u{200e}', '\u{200f}', '\u{feff}'])
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}');
        for ch in forbidden {
            for line in [
                format!("/help {ch}a"),
                format!("/help a{ch}b"),
                format!("/help a{ch}"),
            ] {
                assert_eq!(
                    guard.admit(caller, ROOM, &[HELP], &line, 0).unwrap_err(),
                    Denial::InvalidArguments
                );
            }
        }
        assert!(guard.charges.is_empty());
    }

    fn send(
        guard: &mut SlashCommandGuard,
        channel: Channel,
        user: i64,
        now: u64,
    ) -> Result<(), Denial> {
        let caller = access(channel, user, Role::Member);
        guard
            .admit(
                caller,
                channel,
                &[Command { channel, ..HELP }],
                "/help",
                now,
            )
            .map(|_| ())
    }

    #[test]
    fn user_limit_follows_actor_across_rooms_and_bots_in_a_sliding_window() {
        let mut guard = SlashCommandGuard::default();
        send(&mut guard, ROOM, 3, 0).unwrap();
        for _ in 1..USER_LIMIT {
            send(&mut guard, OTHER_ROOM, 3, 10).unwrap();
        }
        let caller = access(ROOM, 3, Role::Moderator);
        assert_eq!(
            guard
                .admit(caller, ROOM, &[ADMIN], "/manage_v2", WINDOW_MS - 1)
                .unwrap_err(),
            Denial::UserLimit
        );
        assert_eq!(guard.counts.get(&Scope::Channel(1, 7)), Some(&1));
        send(&mut guard, OTHER_TENANT, 3, WINDOW_MS - 1).unwrap();
        send(&mut guard, ROOM, 3, WINDOW_MS).unwrap();
        assert_eq!(send(&mut guard, ROOM, 3, WINDOW_MS), Err(Denial::UserLimit));
        send(&mut guard, ROOM, 3, WINDOW_MS + 10).unwrap();
    }

    #[test]
    fn channel_limit_spans_users_and_denial_does_not_charge_the_user() {
        let mut guard = SlashCommandGuard::default();
        for user in 1..=i64::try_from(CHANNEL_LIMIT).unwrap() {
            send(&mut guard, ROOM, user, 1).unwrap();
        }
        let fresh = i64::MAX;
        assert_eq!(
            send(&mut guard, ROOM, fresh, WINDOW_MS),
            Err(Denial::ChannelLimit)
        );
        send(&mut guard, OTHER_TENANT, fresh, WINDOW_MS).unwrap();
        for _ in 0..USER_LIMIT {
            send(&mut guard, OTHER_ROOM, fresh, WINDOW_MS).unwrap();
        }
        send(&mut guard, ROOM, 1, WINDOW_MS + 1).unwrap();
    }

    #[test]
    fn clock_regression_and_overflow_never_reset_budgets() {
        let mut guard = SlashCommandGuard::default();
        send(&mut guard, ROOM, 1, 12).unwrap();
        for now in [11, u64::MAX] {
            assert_eq!(send(&mut guard, ROOM, 1, now), Err(Denial::InvalidTime));
        }
        assert_eq!(guard.charges.len(), 1);
        send(&mut guard, ROOM, 1, u64::MAX - WINDOW_MS).unwrap();
        assert_eq!(guard.charges.len(), 1);
    }

    #[test]
    fn tenant_at_capacity_leaves_room_for_another_tenant() {
        let mut guard = SlashCommandGuard::default();
        for id in 1..=i64::try_from(MAX_TENANT_LIVE_CHARGES).unwrap() {
            send(
                &mut guard,
                Channel {
                    channel_id: id,
                    ..ROOM
                },
                id,
                0,
            )
            .unwrap();
        }
        assert_eq!(
            send(&mut guard, ROOM, i64::MAX, WINDOW_MS - 1),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.charges.len(), MAX_TENANT_LIVE_CHARGES);
        assert!(!guard
            .counts
            .contains_key(&Scope::User(ROOM.tenant_id, i64::MAX)));
        send(&mut guard, OTHER_TENANT, i64::MAX, WINDOW_MS - 1).unwrap();
        send(&mut guard, ROOM, i64::MAX, WINDOW_MS).unwrap();
        assert_eq!(guard.counts.get(&Scope::Tenant(ROOM.tenant_id)), Some(&1));
        assert_eq!(guard.charges.len(), 2);
    }

    #[test]
    fn capacity_never_evicts_live_charges_and_expiry_reclaims_all_scopes() {
        let mut guard = SlashCommandGuard::default();
        for tenant_id in 1..=i64::try_from(MAX_LIVE_CHARGES).unwrap() {
            send(&mut guard, Channel { tenant_id, ..ROOM }, 1, 0).unwrap();
        }
        assert_eq!(
            send(&mut guard, OTHER_TENANT, 1, WINDOW_MS - 1),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.charges.len(), MAX_LIVE_CHARGES);
        assert_eq!(guard.counts.len(), MAX_LIVE_CHARGES * 3);
        send(&mut guard, OTHER_TENANT, 1, WINDOW_MS).unwrap();
        assert_eq!(guard.charges.len(), 1);
        assert_eq!(guard.counts.len(), 3);
    }
}
