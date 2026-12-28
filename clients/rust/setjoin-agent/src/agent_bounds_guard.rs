//! Stage B local command admission (#1008, #1013). Keep one guard per authenticated
//! run and retire the run on state loss. Only the supervisor supplies policy, live
//! grant state, Unix seconds and the actual destination. Never trust tool hints.
//!
//! A local executor must have no external network access. External handoffs use
//! HTTPS on port 443, a fixed tool route, validated public DNS peers and no redirects.
//! The transport owns those checks and must cancel on revocation. This module does
//! no I/O and grants no exemption from server authorization or action confirmation.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use url::Host;

pub const MAX_HOSTS: usize = 32;
pub const MAX_COMMANDS: u32 = 10_000;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const REVIEW_SECONDS: i64 = 900;

// Mirror the bundled MCP catalog. Mixed calendar mutations can invite other
// users, so treat the entire tool as requiring a reviewed destination.
const LOCAL_TOOLS: &[&str] = &[
    "agent_who_am_i",
    "agent_action_status",
    "mail_search",
    "mail_get_thread",
    "mail_upsert_draft",
    "mail_organize",
    "calendar_list",
    "calendar_get",
    "calendar_freebusy",
    "drive_search",
    "drive_read_text",
    "drive_write_draft",
    "chat_list_channels",
    "chat_read_messages",
];
const REVIEWED_TOOLS: &[&str] = &[
    "mail_send",
    "mail_trash",
    "calendar_propose_mutate",
    "drive_share",
    "drive_delete",
    "chat_post_message",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub agent_id: i64,
    pub run_id: i64,
    pub generation: i64,
}

impl Binding {
    fn valid(self) -> bool {
        self.tenant_id > 0
            && self.owner_id > 0
            && self.agent_id > 0
            && self.run_id > 0
            && self.generation > 0
    }
}

/// Immutable ceiling. An empty host list with a zero byte budget disables egress.
pub struct Policy<'a> {
    pub binding: Binding,
    pub tools: &'a [&'a str],
    pub hosts: &'a [&'a str],
    pub max_commands: u32,
    /// Cumulative request body bytes over this run, including failed handoffs.
    pub max_egress_bytes: usize,
    /// Exclusive Unix deadline.
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub enum GrantState {
    Active,
    Revoked,
    Disabled,
}

/// Independently resolved immediately before review and again at handoff.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: GrantState,
    pub now: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Destination<'a> {
    Local,
    External { host: &'a str },
}

pub struct Command<'a> {
    pub binding: Binding,
    pub tool: &'a str,
    pub destination: Destination<'a>,
    /// Complete immutable arguments, including all bytes intended for egress.
    pub payload: &'a [u8],
}

/// Internal reasons only. Never include tool input in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    WrongBinding,
    Stopped,
    InvalidTime,
    Expired,
    ToolDenied,
    HostDenied,
    InvalidPayload,
    ApprovalRequired,
    BudgetExceeded,
}

fn valid_host(raw: &str) -> bool {
    raw.len() <= 253
        && raw.contains('.')
        && ![
            ".localhost",
            ".local",
            ".internal",
            ".arpa",
            ".lan",
            ".localdomain",
        ]
        .iter()
        .any(|suffix| raw.ends_with(suffix))
        && raw.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && matches!(Host::parse(raw), Ok(Host::Domain(name)) if name == raw)
}

fn unique_valid(values: &[&str], valid: impl Fn(&str) -> bool) -> bool {
    let mut rest = values;
    while let Some((value, others)) = rest.split_first() {
        if !valid(value) || others.contains(value) {
            return false;
        }
        rest = others;
    }
    true
}

impl Policy<'_> {
    fn valid(&self) -> bool {
        self.binding.valid()
            && self.expires_at > 0
            && (1..=MAX_COMMANDS).contains(&self.max_commands)
            && (1..=LOCAL_TOOLS.len() + REVIEWED_TOOLS.len()).contains(&self.tools.len())
            && self.hosts.len() <= MAX_HOSTS
            && self.hosts.is_empty() == (self.max_egress_bytes == 0)
            && self.max_egress_bytes <= MAX_PAYLOAD_BYTES * self.max_commands as usize
            && unique_valid(self.tools, |t| {
                LOCAL_TOOLS.contains(&t) || REVIEWED_TOOLS.contains(&t)
            })
            && unique_valid(self.hosts, valid_host)
    }
}

/// A run-specific, one-way stop signal. Share it with the revocation listener
/// and check it before every further side effect in a multi-step executor.
#[derive(Clone)]
pub struct Revocation {
    binding: Binding,
    stopped: Arc<AtomicBool>,
}

impl Revocation {
    pub fn revoke(&self, binding: Binding) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.stopped.store(true, Ordering::Release);
        Ok(())
    }

    pub fn check(&self) -> Result<(), Denial> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(Denial::Stopped);
        }
        Ok(())
    }
}

/// A single-use review. Dropping it rejects the command.
pub struct Pending<'a> {
    command: Command<'a>,
    run: Revocation,
    deadline: i64,
    approved: bool,
}

impl<'a> Pending<'a> {
    pub fn command(&self) -> &Command<'a> {
        &self.command
    }

    fn check_run(&self, run: &Revocation) -> Result<(), Denial> {
        if !Arc::ptr_eq(&run.stopped, &self.run.stopped) {
            return Err(Denial::WrongBinding);
        }
        run.check()
    }
}

/// Retain only in the trusted user interface. Neither the command executor
/// nor a holder of a preview can derive this authority from the run IDs.
pub struct OwnerReview(Revocation);

impl OwnerReview {
    /// Call only on explicit confirmation from the authenticated owner's UI
    /// for this exact preview. Never expose this operation to the agent.
    pub fn approve<'c>(
        &self,
        owner: Binding,
        mut pending: Pending<'c>,
    ) -> Result<Pending<'c>, Denial> {
        pending.check_run(&self.0)?;
        if owner != self.0.binding {
            return Err(Denial::WrongBinding);
        }
        pending.approved = true;
        Ok(pending)
    }
}

pub struct AgentBoundsGuard<'a> {
    policy: Policy<'a>,
    run: Revocation,
    last_now: i64,
    commands_left: u32,
    bytes_left: usize,
}

impl<'a> AgentBoundsGuard<'a> {
    /// Split dispatch and human approval authority once at trusted run setup.
    pub fn start(policy: Policy<'a>) -> Result<(Self, OwnerReview), Denial> {
        if !policy.valid() {
            return Err(Denial::InvalidPolicy);
        }
        let guard = Self {
            run: Revocation {
                binding: policy.binding,
                stopped: Arc::new(AtomicBool::new(false)),
            },
            last_now: 0,
            commands_left: policy.max_commands,
            bytes_left: policy.max_egress_bytes,
            policy,
        };
        let owner = OwnerReview(guard.revocation());
        Ok((guard, owner))
    }

    pub fn revocation(&self) -> Revocation {
        self.run.clone()
    }

    /// Observe trusted changes even while waiting for user input. Terminal
    /// evidence wins over malformed commands and cannot be undone by stale state.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        let binding = self.policy.binding;
        if live.binding != binding {
            return Err(Denial::WrongBinding);
        }
        self.run.check()?;
        if !matches!(live.state, GrantState::Active) {
            self.run.revoke(binding)?;
            return Err(Denial::Stopped);
        }
        if live.now <= 0 || live.now < self.last_now {
            self.run.revoke(binding)?;
            return Err(Denial::InvalidTime);
        }
        if live.now >= self.policy.expires_at {
            self.run.revoke(binding)?;
            return Err(Denial::Expired);
        }
        self.last_now = live.now;
        Ok(())
    }

    pub fn prepare<'c>(&mut self, live: Live, command: Command<'c>) -> Result<Pending<'c>, Denial> {
        self.observe(live)?;
        if command.binding != self.policy.binding {
            return Err(Denial::WrongBinding);
        }
        if !self.policy.tools.contains(&command.tool) {
            return Err(Denial::ToolDenied);
        }
        if !(1..=MAX_PAYLOAD_BYTES).contains(&command.payload.len()) {
            return Err(Denial::InvalidPayload);
        }
        match command.destination {
            Destination::Local if !LOCAL_TOOLS.contains(&command.tool) => {
                return Err(Denial::HostDenied);
            }
            Destination::External { host } if !self.policy.hosts.contains(&host) => {
                return Err(Denial::HostDenied);
            }
            _ => {}
        }
        self.remaining(&command)?;
        let deadline = live
            .now
            .checked_add(REVIEW_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        Ok(Pending {
            command,
            run: self.revocation(),
            deadline,
            approved: false,
        })
    }

    fn remaining(&self, command: &Command<'_>) -> Result<(u32, usize), Denial> {
        let bytes = match command.destination {
            Destination::Local => 0,
            Destination::External { .. } => command.payload.len(),
        };
        let commands = self
            .commands_left
            .checked_sub(1)
            .ok_or(Denial::BudgetExceeded)?;
        let remaining = self
            .bytes_left
            .checked_sub(bytes)
            .ok_or(Denial::BudgetExceeded)?;
        Ok((commands, remaining))
    }

    /// Consume the review, recheck live authority and debit before invoking the
    /// executor. Queued previews reserve no budget. Retries require a fresh review.
    pub fn dispatch<T>(
        &mut self,
        live: Live,
        pending: Pending<'_>,
        execute: impl FnOnce(&Command<'_>, &Revocation) -> T,
    ) -> Result<T, Denial> {
        self.observe(live)?;
        pending.check_run(&self.run)?;
        if live.now >= pending.deadline {
            return Err(Denial::Expired);
        }
        if pending.command.destination != Destination::Local && !pending.approved {
            return Err(Denial::ApprovalRequired);
        }
        (self.commands_left, self.bytes_left) = self.remaining(&pending.command)?;
        self.run.check()?;
        let result = execute(&pending.command, &self.run);
        self.run.check()?;
        Ok(result)
    }
}

impl Drop for AgentBoundsGuard<'_> {
    fn drop(&mut self) {
        self.run.stopped.store(true, Ordering::Release);
    }
}

macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => {
        $(impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[redacted]")
            }
        })+
    };
}

redacted_debug!(
    Binding,
    Policy<'_>,
    Live,
    Destination<'_>,
    Command<'_>,
    Revocation,
    OwnerReview,
    Pending<'_>,
    AgentBoundsGuard<'_>,
);

#[cfg(test)]
mod tests;
