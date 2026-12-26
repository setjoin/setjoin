//! In-memory POP3 transaction admission. Share one guard per tenant across
//! all listeners. The lock is process-local. Keep the session alive through
//! transfer and UPDATE, and drop it on disconnect or terminal denial.
//!
//! Supply fresh server evidence on every command. Serialize admission with
//! revocation and message changes. DELE only permits marking a message.
//! Recheck authority, holds and immutability under the reducer's write lock
//! before committing deletions at QUIT. This module performs no I/O.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::HashSet;
use std::sync::Mutex;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_sessions: usize,
    pub max_commands: u32,
    pub max_bytes: u64,
    pub max_top_lines: u32,
}

/// Inclusive implementation ceilings. Supply positive deployment limits.
pub const MAX_POLICY: Policy = Policy {
    max_sessions: 4096,
    max_commands: 1_000_000,
    max_bytes: 64 * 1024 * 1024 * 1024,
    max_top_lines: 1_000_000,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Active user and mailbox with an explicit live POP3 grant.
    Authorized,
    Revoked,
    Frozen,
}

/// Trusted access evidence, independent of the requesting principal.
/// Supply None for missing or incomplete reads.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub status: Status,
    /// First excluded Unix second. A refresh cannot extend this session.
    pub expires_at: i64,
    pub legal_hold: bool,
    pub allow_delete: bool,
}

pub struct Access {
    tls: bool,
    direct: Option<Binding>,
    live: Option<Snapshot>,
}

fn require_direct_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Option<Binding> {
    if user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().is_owner()
        || user.user() != mailbox.actor()
        || user.generation() != mailbox.generation()
    {
        return None;
    }
    Some(Binding {
        tenant_id: user.domain_id()?,
        mailbox_id: mailbox.mailbox(),
        user_id: user.user(),
        generation: user.generation(),
    })
}

impl Access {
    /// TLS must reflect the established transport. Forward terminal evidence
    /// even if fresh principals can no longer be minted.
    pub fn new(
        tls: bool,
        principals: Option<(&UserPrincipal, &MailboxPrincipal)>,
        live: Option<Snapshot>,
    ) -> Self {
        Self {
            tls,
            direct: principals.and_then(|(user, mailbox)| require_direct_user(user, mailbox)),
            live,
        }
    }

    fn authorize(self, tenant_id: i64) -> Result<Snapshot, Denial> {
        let live = self.live.ok_or(Denial::Denied)?;
        if !self.tls
            || live.binding.tenant_id != tenant_id
            || live.binding.generation == Generation(0)
            || self.direct != Some(live.binding)
            || live.status != Status::Authorized
        {
            return Err(Denial::Denied);
        }
        Ok(live)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Retr {
        number: u32,
    },
    Top {
        number: u32,
        lines: u32,
    },
    Dele {
        number: u32,
    },
    /// Charge one non-message command. Grants no message access.
    Control,
}

/// Metadata for the exact command in the locked maildrop. Never take size,
/// hold or immutability from a client. Return None on any uncertainty.
pub struct Message {
    pub binding: Binding,
    pub command: Command,
    /// Positive upper bound on the complete RETR/TOP wire response,
    /// including headers, CRLF, dot stuffing and terminating line.
    pub wire_bytes: u64,
    pub legal_hold: bool,
    pub immutable: bool,
}

/// Missing, protected, oversized and out-of-scope messages all yield Denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidPolicy,
    Denied,
    Busy,
    Revoked,
    Frozen,
    Expired,
    CommandLimit,
}

pub struct Pop3RetrBudgetGuard {
    tenant_id: i64,
    policy: Policy,
    readers: Mutex<HashSet<MailboxId>>,
}

impl Pop3RetrBudgetGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Denied);
        }
        if !(1..=MAX_POLICY.max_sessions).contains(&policy.max_sessions)
            || !(1..=MAX_POLICY.max_commands).contains(&policy.max_commands)
            || !(1..=MAX_POLICY.max_bytes).contains(&policy.max_bytes)
            || !(1..=MAX_POLICY.max_top_lines).contains(&policy.max_top_lines)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            readers: Mutex::new(HashSet::new()),
        })
    }

    pub fn open(&self, access: Access, now: i64) -> Result<Session<'_>, Denial> {
        let live = access.authorize(self.tenant_id)?;
        if now < 0 || now >= live.expires_at {
            return Err(Denial::Denied);
        }

        // A change of owner or generation must not create a second reader.
        let mut readers = self.readers.lock().map_err(|_| Denial::Busy)?;
        if readers.len() >= self.policy.max_sessions || readers.contains(&live.binding.mailbox_id) {
            return Err(Denial::Busy);
        }
        readers.try_reserve(1).map_err(|_| Denial::Busy)?;
        readers.insert(live.binding.mailbox_id);
        Ok(Session {
            guard: self,
            binding: live.binding,
            expires_at: live.expires_at,
            last_seen: now,
            terminal: None,
            commands_left: self.policy.max_commands,
            bytes_left: self.policy.max_bytes,
            lines_left: self.policy.max_top_lines,
        })
    }
}

#[must_use = "dropping the session releases its exclusive mailbox lock"]
pub struct Session<'a> {
    guard: &'a Pop3RetrBudgetGuard,
    binding: Binding,
    expires_at: i64,
    last_seen: i64,
    terminal: Option<Denial>,
    commands_left: u32,
    bytes_left: u64,
    lines_left: u32,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // Remove our own entry even on poison. New admissions still fail closed.
        let mut readers = self.guard.readers.lock().unwrap_or_else(|e| e.into_inner());
        readers.remove(&self.binding.mailbox_id);
    }
}

impl Session<'_> {
    fn revalidate(&mut self, access: Access, now: i64) -> Result<Snapshot, Denial> {
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let live = access
            .live
            .filter(|s| s.binding == self.binding)
            .ok_or(Denial::Denied)?;
        // Matching evidence is decisive even after TLS or the grant is lost,
        // with an unusable clock, or with an exhausted command budget.
        let reason = match live.status {
            Status::Revoked => Some(Denial::Revoked),
            Status::Frozen => Some(Denial::Frozen),
            Status::Authorized => None,
        };
        if let Some(reason) = reason {
            self.terminal = Some(reason);
            return Err(reason);
        }
        access.authorize(self.guard.tenant_id)?;
        if now < self.last_seen {
            return Err(Denial::Denied);
        }
        self.expires_at = self.expires_at.min(live.expires_at);
        if now >= self.expires_at {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        self.last_seen = now;
        Ok(live)
    }

    /// Count every authenticated attempt, including failed probes. Only a
    /// successful retrieval spends bytes and requested TOP body lines.
    /// The lookup must read bounded metadata only. Emit no data before Ok
    /// and never exceed the reserved response size or requested line count.
    pub fn admit(
        &mut self,
        access: Access,
        now: i64,
        command: Command,
        lookup: impl FnOnce(Binding, Command) -> Option<Message>,
    ) -> Result<(), Denial> {
        let live = self.revalidate(access, now)?;
        self.commands_left = self
            .commands_left
            .checked_sub(1)
            .ok_or(Denial::CommandLimit)?;
        let (number, lines) = match command {
            Command::Control => return Ok(()),
            Command::Dele { .. } if live.legal_hold || !live.allow_delete => {
                return Err(Denial::Denied);
            }
            Command::Dele { number } | Command::Retr { number } => (number, 0),
            Command::Top { number, lines } => (number, lines),
        };
        let lines_left = self.lines_left.checked_sub(lines).ok_or(Denial::Denied)?;
        let deleting = matches!(command, Command::Dele { .. });
        if number == 0 || (!deleting && self.bytes_left == 0) {
            return Err(Denial::Denied);
        }
        let message = lookup(self.binding, command)
            .filter(|m| m.binding == self.binding && m.command == command)
            .ok_or(Denial::Denied)?;
        if deleting {
            if message.legal_hold || message.immutable {
                return Err(Denial::Denied);
            }
            return Ok(());
        }
        if message.wire_bytes == 0 {
            return Err(Denial::Denied);
        }
        self.bytes_left = self
            .bytes_left
            .checked_sub(message.wire_bytes)
            .ok_or(Denial::Denied)?;
        self.lines_left = lines_left;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const POLICY: Policy = Policy {
        max_sessions: 2,
        max_commands: 10,
        max_bytes: 100,
        max_top_lines: 3,
    };
    const RETR: Command = Command::Retr { number: 1 };
    const DELE: Command = Command::Dele { number: 1 };

    fn top(lines: u32) -> Command {
        Command::Top { number: 1, lines }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            binding: Binding {
                tenant_id: 1,
                mailbox_id: MailboxId::new(2).expect("positive mailbox"),
                user_id: ActorId::new(3).expect("positive user"),
                generation: Generation(4),
            },
            status: Status::Authorized,
            expires_at: 100,
            legal_hold: false,
            allow_delete: true,
        }
    }

    fn mismatches() -> [Binding; 5] {
        let original = snapshot().binding;
        [
            Binding {
                tenant_id: 2,
                ..original
            },
            Binding {
                mailbox_id: MailboxId::new(9).expect("positive mailbox"),
                ..original
            },
            Binding {
                user_id: ActorId::new(9).expect("positive user"),
                ..original
            },
            Binding {
                generation: Generation(5),
                ..original
            },
            Binding {
                generation: Generation(0),
                ..original
            },
        ]
    }

    // Project the sealed principals without minting credentials in unit tests.
    fn access(live: Snapshot) -> Access {
        Access {
            tls: true,
            direct: Some(live.binding),
            live: Some(live),
        }
    }

    fn message(binding: Binding, command: Command) -> Message {
        Message {
            binding,
            command,
            wire_bytes: 25,
            legal_hold: false,
            immutable: false,
        }
    }

    fn no_lookup(_: Binding, _: Command) -> Option<Message> {
        panic!("unexpected message lookup")
    }

    fn grant(binding: Binding, command: Command) -> Option<Message> {
        Some(message(binding, command))
    }

    #[test]
    fn rejects_invalid_tenants_and_policy_instead_of_clamping() {
        assert!(Pop3RetrBudgetGuard::new(1, MAX_POLICY).is_ok());
        for tenant in [0, -1] {
            assert!(matches!(
                Pop3RetrBudgetGuard::new(tenant, POLICY),
                Err(Denied)
            ));
        }
        for policy in [
            Policy {
                max_sessions: 0,
                ..POLICY
            },
            Policy {
                max_commands: 0,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_top_lines: 0,
                ..POLICY
            },
            Policy {
                max_sessions: MAX_POLICY.max_sessions + 1,
                ..POLICY
            },
            Policy {
                max_commands: MAX_POLICY.max_commands + 1,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_POLICY.max_bytes + 1,
                ..POLICY
            },
            Policy {
                max_top_lines: MAX_POLICY.max_top_lines + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                Pop3RetrBudgetGuard::new(1, policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn invalid_access_cannot_probe_a_busy_mailbox_or_read_messages() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let live = snapshot();
        let mut session = guard.open(access(live), 5)?;
        let invalid = || {
            [
                Access {
                    tls: false,
                    ..access(live)
                },
                Access::new(true, None, Some(live)),
                Access {
                    live: None,
                    ..access(live)
                },
                access(Snapshot {
                    binding: Binding {
                        generation: Generation(0),
                        ..live.binding
                    },
                    ..live
                }),
                access(Snapshot {
                    binding: Binding {
                        tenant_id: 2,
                        ..live.binding
                    },
                    ..live
                }),
            ]
        };
        for attempt in invalid() {
            assert!(matches!(guard.open(attempt, 5), Err(Denied)));
        }
        for attempt in invalid() {
            assert_eq!(session.admit(attempt, 6, RETR, no_lookup), Err(Denied));
        }
        for binding in mismatches() {
            let wrong = || Access {
                direct: Some(binding),
                ..access(live)
            };
            assert!(matches!(guard.open(wrong(), 5), Err(Denied)));
            assert_eq!(session.admit(wrong(), 6, RETR, no_lookup), Err(Denied));
            let foreign = Snapshot {
                binding,
                status: Status::Frozen,
                ..live
            };
            assert_eq!(
                session.admit(access(foreign), 6, RETR, no_lookup),
                Err(Denied)
            );
        }
        assert_eq!(session.commands_left, POLICY.max_commands);
        session.admit(access(live), 5, RETR, grant)
    }

    #[test]
    fn drop_releases_only_the_original_mailbox_slot() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let other = Pop3RetrBudgetGuard::new(2, POLICY)?;
        let mut live = snapshot();
        let first = guard.open(access(live), 1)?;
        live.binding.tenant_id = 2;
        let _independent = other.open(access(live), 1)?;
        live.binding.tenant_id = 1;
        live.binding.generation = Generation(9);
        live.binding.user_id = ActorId::new(7).expect("positive user");
        assert!(matches!(guard.open(access(live), 1), Err(Busy)));
        live.binding.mailbox_id = MailboxId::new(3).expect("positive mailbox");
        let _second = guard.open(access(live), 1)?;
        let mut third = live;
        third.binding.mailbox_id = MailboxId::new(4).expect("positive mailbox");
        assert!(matches!(guard.open(access(third), 1), Err(Busy)));
        drop(first);
        assert!(matches!(guard.open(access(live), 1), Err(Busy)));
        let _reopened = guard.open(access(snapshot()), 1)?;
        Ok(())
    }

    #[test]
    fn concurrent_readers_cannot_both_acquire_the_same_mailbox() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let attempt = || {
                barrier.wait();
                let result = guard.open(access(snapshot()), 1);
                // Keep the winning session alive until both opens finish.
                barrier.wait();
                result.map(drop)
            };
            let peer = scope.spawn(attempt);
            let outcomes = (attempt(), peer.join().expect("reader finished"));
            assert!(matches!(
                outcomes,
                (Ok(()), Err(Busy)) | (Err(Busy), Ok(()))
            ));
        });
        guard.open(access(snapshot()), 1).map(drop)
    }

    #[test]
    fn matching_terminal_evidence_always_wins_and_cannot_be_replaced() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(
            1,
            Policy {
                max_commands: 1,
                ..POLICY
            },
        )?;
        let live = snapshot();
        for (status, reason) in [(Status::Frozen, Frozen), (Status::Revoked, Revoked)] {
            let terminal = Snapshot {
                status,
                expires_at: -1,
                ..live
            };
            assert!(matches!(guard.open(access(terminal), 5), Err(Denied)));
            for now in [-1, 0, 5, i64::MAX] {
                let mut session = guard.open(access(live), 5)?;
                session.admit(access(live), 5, Command::Control, no_lookup)?;
                let lost = Access::new(false, None, Some(terminal));
                assert_eq!(session.admit(lost, now, DELE, no_lookup), Err(reason));
                assert_eq!(session.admit(access(live), 6, RETR, no_lookup), Err(reason));
                for next in [Status::Revoked, Status::Frozen] {
                    let update = Snapshot {
                        status: next,
                        ..live
                    };
                    assert_eq!(
                        session.admit(access(update), -1, top(0), no_lookup),
                        Err(reason)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_clocks_cannot_probe_or_reopen_an_expired_session() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let live = snapshot();
        let mut session = guard.open(access(live), 5)?;
        for now in [-1, live.expires_at] {
            assert!(matches!(guard.open(access(live), now), Err(Denied)));
        }
        for now in [-1, 4] {
            assert_eq!(
                session.admit(access(live), now, DELE, no_lookup),
                Err(Denied)
            );
        }
        assert_eq!(session.commands_left, POLICY.max_commands);
        let shorter = Snapshot {
            expires_at: 7,
            ..live
        };
        session.admit(access(shorter), 6, RETR, grant)?;
        assert_eq!(
            session.admit(access(live), 7, RETR, no_lookup),
            Err(Expired)
        );
        let revoked = Snapshot {
            status: Status::Revoked,
            ..live
        };
        assert_eq!(
            session.admit(access(revoked), -1, DELE, no_lookup),
            Err(Expired)
        );
        assert_eq!(
            session.admit(access(live), 6, RETR, no_lookup),
            Err(Expired)
        );
        Ok(())
    }

    #[test]
    fn dele_requires_live_permission_and_unprotected_mailbox_and_item() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let live = snapshot();
        let mut session = guard.open(access(live), 0)?;
        for blocked in [
            Snapshot {
                legal_hold: true,
                ..live
            },
            Snapshot {
                allow_delete: false,
                ..live
            },
        ] {
            assert_eq!(
                session.admit(access(blocked), 0, DELE, no_lookup),
                Err(Denied)
            );
        }
        for (legal_hold, immutable) in [(true, false), (false, true), (true, true)] {
            let protected = |b, c| {
                Some(Message {
                    legal_hold,
                    immutable,
                    ..message(b, c)
                })
            };
            assert_eq!(session.admit(access(live), 0, DELE, protected), Err(Denied));
            session.admit(access(live), 0, RETR, protected)?;
        }
        session.admit(access(live), 0, DELE, grant)?;
        assert_eq!(session.bytes_left, 25);
        Ok(())
    }

    #[test]
    fn command_cap_includes_failed_probes_and_control_commands() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(
            1,
            Policy {
                max_commands: 3,
                ..POLICY
            },
        )?;
        let live = snapshot();
        let mut session = guard.open(access(live), 0)?;
        session.admit(access(live), 0, Command::Control, no_lookup)?;
        assert_eq!(
            session.admit(access(live), 0, RETR, |_, _| None),
            Err(Denied)
        );
        session.admit(access(live), 0, top(0), grant)?;
        for command in [RETR, top(1), DELE, Command::Control] {
            assert_eq!(
                session.admit(access(live), 0, command, no_lookup),
                Err(CommandLimit)
            );
        }
        Ok(())
    }

    #[test]
    fn message_evidence_must_bind_the_entire_command_and_session() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let live = snapshot();
        let mut session = guard.open(access(live), 0)?;
        for binding in mismatches() {
            let wrong = |_, c| grant(binding, c);
            assert_eq!(session.admit(access(live), 0, RETR, wrong), Err(Denied));
        }
        for wrong in [
            Command::Top {
                number: 2,
                lines: 1,
            },
            top(2),
            RETR,
        ] {
            let lookup = |b, _| grant(b, wrong);
            assert_eq!(session.admit(access(live), 0, top(1), lookup), Err(Denied));
        }
        assert_eq!(session.bytes_left, POLICY.max_bytes);
        assert_eq!(session.lines_left, POLICY.max_top_lines);
        Ok(())
    }

    #[test]
    fn top_and_retr_share_bytes_and_only_success_spends_lines() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let live = snapshot();
        let mut session = guard.open(access(live), 0)?;
        session.admit(access(live), 0, RETR, grant)?;
        for wire_bytes in [0, 76, u64::MAX] {
            let bad = |b, c| {
                Some(Message {
                    wire_bytes,
                    ..message(b, c)
                })
            };
            assert_eq!(session.admit(access(live), 0, top(3), bad), Err(Denied));
        }
        session.admit(access(live), 0, top(1), grant)?;
        session.admit(access(live), 0, top(2), grant)?;
        assert_eq!(
            session.admit(access(live), 0, top(1), no_lookup),
            Err(Denied)
        );
        session.admit(access(live), 0, top(0), grant)?;
        for command in [RETR, top(0)] {
            assert_eq!(
                session.admit(access(live), 0, command, no_lookup),
                Err(Denied)
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_numbers_and_excess_lines_never_reach_lookup() -> Result<(), Denial> {
        let guard = Pop3RetrBudgetGuard::new(1, POLICY)?;
        let live = snapshot();
        let mut session = guard.open(access(live), 0)?;
        for command in [
            Command::Retr { number: 0 },
            Command::Top {
                number: 0,
                lines: 0,
            },
            Command::Dele { number: 0 },
            top(4),
            top(u32::MAX),
        ] {
            assert_eq!(
                session.admit(access(live), 0, command, no_lookup),
                Err(Denied)
            );
        }
        session.admit(access(live), 0, top(3), grant)
    }
}
