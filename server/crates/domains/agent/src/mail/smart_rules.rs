//! SR6 (#770). Offline plans for MCP, REST and CLI. Inputs are trusted PolicyGate
//! and reducer projections, never authority or match flags supplied by an agent.
//! No tool registration, message content, agent memory, or write capability.
#![forbid(unsafe_code)]

use crate::recommendations::{canonical_uuid, GrantKey};
use crate::{actions, framing, sha256_hex};
use serde::Serialize;
use setjoin_authz::policy_gate::ProtocolSurface;
use setjoin_contracts::ids::{ActorId, MailboxId, MessageId};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

pub mod advisor;

const REPLAY_WINDOW: Duration = Duration::from_secs(7_776_000);
const MAX_MESSAGES: usize = 1_000;
const MAX_RULES: usize = 100;
const MAX_PENDING: usize = 10;
pub const DEFAULT_TTL: Duration = Duration::from_secs(900);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidRule,
    InvalidSnapshot,
    Capacity,
    InvalidTicket,
    AlreadyDecided,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target<'a> {
    pub grant: GrantKey<'a>,
    pub primary_mailbox: MailboxId,
}

/// Fresh decision for exactly one required scope, including grant liveness,
/// owner permissions, primary mailbox ownership and organization policy.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub target: Target<'a>,
    pub agent_access_enabled: bool,
    pub gate_allowed: bool,
    pub effective_scope: &'a str,
    pub as_of: SystemTime,
    pub personal_rules: usize,
}

impl Policy<'_> {
    fn require(self, target: Target<'_>, scope: &'static str) -> Result<(), Denial> {
        if !self.agent_access_enabled
            || !self.gate_allowed
            || self.target.grant.domain_id <= 0
            || !canonical_uuid(self.target.grant.grant_id)
            || self.target != target
            || self.effective_scope.len() != scope.len()
            || self.effective_scope != scope
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn allow_proposal(self, target: Target<'_>) -> Result<(), Denial> {
        self.require(target, "mail:act")?;
        if self.personal_rules >= MAX_RULES {
            return Err(Denial::Capacity);
        }
        Ok(())
    }
}

/// One page of personal rule metadata. No message or rule bodies.
#[derive(Clone, Copy)]
pub struct ListedRule<'a> {
    pub target: Target<'a>,
    pub id: i64,
    pub name: &'a str,
    pub enabled: bool,
}

pub fn rules_list<'a>(
    policy: Policy<'_>,
    page: &'a [ListedRule<'a>],
) -> Result<&'a [ListedRule<'a>], Denial> {
    policy.require(policy.target, "mail:read")?;
    if page.len() > framing::MAX_LIST_ITEMS || page.len() > policy.personal_rules {
        return Err(Denial::InvalidSnapshot);
    }
    let mut seen = BTreeSet::new();
    for row in page {
        if row.target != policy.target
            || row.id <= 0
            || !seen.insert(row.id)
            || !text(row.name, 200)
        {
            return Err(Denial::InvalidSnapshot);
        }
    }
    Ok(page)
}

// Reject ambiguous display text instead of silently changing the rule.
fn text(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len())
        && value.trim() == value
        && !value.contains(['<', '>'])
        && !value
            .chars()
            .any(|c| c.is_control() || framing::is_dangerous_unicode(c))
}

/// Closed Stage A subset of personal delivery rules. A flat conjunction and
/// ordered, parameter-free actions leave no room for arbitrary instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition<'a> {
    FromEquals(&'a str),
    SubjectContains(&'a str),
    HasAttachments,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Archive,
    MuteThread,
    MarkRead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Rule<'a> {
    pub conditions: &'a [Condition<'a>],
    pub actions: &'a [Action],
}

impl Rule<'_> {
    fn validate(self) -> Result<(), Denial> {
        // Even with quote/backslash escaping, 20 operands of 256 bytes fit
        // the 16 KiB conditions budget. Control characters are disallowed.
        if !(1..=20).contains(&self.conditions.len())
            || !(1..=3).contains(&self.actions.len())
            || !self.conditions.iter().all(|condition| match condition {
                Condition::FromEquals(s) | Condition::SubjectContains(s) => text(s, 256),
                Condition::HasAttachments => true,
            })
            || self
                .actions
                .iter()
                .enumerate()
                .any(|(i, action)| self.actions.iter().take(i).any(|prior| prior == action))
        {
            return Err(Denial::InvalidRule);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct Protection {
    pub replied: bool,
    pub marked: bool,
    pub trusted: bool,
    pub rescued: bool,
}

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub target: Target<'a>,
    pub message: MessageId,
    pub received_at: SystemTime,
    /// The source verified Inbox membership and excluded spam and quarantine.
    pub eligible: bool,
    pub matched: bool,
    pub protection: Protection,
}

/// The reducer evaluated this exact rule on the newest eligible messages.
/// Never accept a separate replacement rule alongside the replay.
#[derive(Clone, Copy)]
pub struct Replay<'a> {
    pub target: Target<'a>,
    pub rule: Rule<'a>,
    pub from: SystemTime,
    pub through: SystemTime,
    pub complete: bool,
    pub rows: &'a [Evidence<'a>],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub scanned: usize,
    pub matches: usize,
    pub hurt: usize,
    pub replied: usize,
    pub marked: usize,
    pub trusted: usize,
    pub rescued: usize,
}

fn increment(count: &mut usize) -> Result<(), Denial> {
    *count = count.checked_add(1).ok_or(Denial::InvalidSnapshot)?;
    Ok(())
}

impl Replay<'_> {
    fn report(self, now: SystemTime) -> Result<Report, Denial> {
        self.rule.validate()?;
        if !self.complete
            || self.through != now
            || now.checked_sub(REPLAY_WINDOW) != Some(self.from)
            || self.rows.len() > MAX_MESSAGES
        {
            return Err(Denial::InvalidSnapshot);
        }
        let hides = self
            .rule
            .actions
            .iter()
            .any(|a| matches!(a, Action::Archive | Action::MuteThread));
        let mut seen = BTreeSet::new();
        let mut report = Report {
            scanned: self.rows.len(),
            ..Report::default()
        };
        for row in self.rows {
            if !row.eligible
                || row.target != self.target
                || !(self.from..=now).contains(&row.received_at)
                || !seen.insert(row.message)
            {
                return Err(Denial::InvalidSnapshot);
            }
            if !row.matched {
                continue;
            }
            increment(&mut report.matches)?;
            let p = row.protection;
            if hides && (p.replied || p.marked || p.trusted || p.rescued) {
                increment(&mut report.hurt)?;
                if p.replied {
                    increment(&mut report.replied)?;
                }
                if p.marked {
                    increment(&mut report.marked)?;
                }
                if p.trusted {
                    increment(&mut report.trusted)?;
                }
                if p.rescued {
                    increment(&mut report.rescued)?;
                }
            }
        }
        Ok(report)
    }
}

pub fn rules_preview(policy: Policy<'_>, replay: Replay<'_>) -> Result<Report, Denial> {
    policy.require(replay.target, "mail:read")?;
    replay.report(policy.as_of)
}

#[derive(Clone, Copy)]
pub struct Human {
    pub surface: ProtocolSurface,
    pub interactive: bool,
    pub domain_id: i64,
    pub actor: ActorId,
}

impl Human {
    fn require_owner(self, grant: GrantKey<'_>) -> Result<(), Denial> {
        if self.surface != ProtocolSurface::Http
            || !self.interactive
            || self.domain_id != grant.domain_id
            || self.actor != grant.owner
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Allocated by the caller under the owner-wide pending-action limit.
pub struct Reservation<'a> {
    pub target: Target<'a>,
    pub action_id: &'a str,
    pub open_for_owner: usize,
    pub ttl: Duration,
}

#[derive(Serialize)]
pub struct Proposal<'a> {
    pub rule: Rule<'a>,
    pub replay: Report,
    pub from: SystemTime,
    pub through: SystemTime,
}

/// Retain one authoritative instance per server-issued ID. No Clone, public
/// constructor or deserializer. Production claiming still needs atomic storage.
pub struct PendingAgentAction<'a> {
    target: Target<'a>,
    action_id: &'a str,
    expires_at: SystemTime,
    proposal: Proposal<'a>,
    payload_sha256: String,
    decided: bool,
}

pub fn rules_propose<'a>(
    policy: Policy<'_>,
    replay: Replay<'a>,
    reservation: Reservation<'a>,
) -> Result<PendingAgentAction<'a>, Denial> {
    policy.allow_proposal(replay.target)?;
    if reservation.target != replay.target {
        return Err(Denial::Forbidden);
    }
    if reservation.open_for_owner >= MAX_PENDING {
        return Err(Denial::Capacity);
    }
    if !canonical_uuid(reservation.action_id)
        || !(Duration::from_secs(60)..=Duration::from_secs(3600)).contains(&reservation.ttl)
    {
        return Err(Denial::InvalidTicket);
    }
    let expires_at = policy
        .as_of
        .checked_add(reservation.ttl)
        .ok_or(Denial::InvalidTicket)?;
    let proposal = Proposal {
        rule: replay.rule,
        replay: replay.report(policy.as_of)?,
        from: replay.from,
        through: replay.through,
    };
    let payload = serde_json::to_value(&proposal).map_err(|_| Denial::InvalidSnapshot)?;
    Ok(PendingAgentAction {
        target: replay.target,
        action_id: reservation.action_id,
        expires_at,
        proposal,
        payload_sha256: sha256_hex(actions::canonical_json_string(&payload).as_bytes()),
        decided: false,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
}

impl<'a> PendingAgentAction<'a> {
    pub const MCP_CODE: i32 = -32042;
    pub const MCP_MODE: &'static str = "url";

    pub fn confirm_url(&self) -> String {
        actions::confirm_url_for("", self.action_id)
    }

    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    pub fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }

    pub fn review(&self, human: Human, now: SystemTime) -> Result<&Proposal<'a>, Denial> {
        human.require_owner(self.target.grant)?;
        if self.decided {
            return Err(Denial::AlreadyDecided);
        }
        if now < self.proposal.through || now >= self.expires_at {
            return Err(Denial::InvalidTicket);
        }
        Ok(&self.proposal)
    }

    /// A successful decision consumes the ticket. Approval only returns the
    /// reviewed create plan. Rejection remains possible at the rule cap.
    pub fn decide(
        &mut self,
        human: Human,
        live: Policy<'_>,
        action_id: &str,
        reviewed_sha256: &str,
        decision: Decision,
    ) -> Result<Option<Rule<'a>>, Denial> {
        self.review(human, live.as_of)?;
        if action_id.len() != 36
            || reviewed_sha256.len() != 64
            || self.action_id != action_id
            || self.payload_sha256 != reviewed_sha256
        {
            return Err(Denial::InvalidTicket);
        }
        let plan = match decision {
            Decision::Approve => {
                live.allow_proposal(self.target)?;
                Some(self.proposal.rule)
            }
            Decision::Reject => {
                live.require(self.target, "mail:act")?;
                None
            }
        };
        self.decided = true;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests;
