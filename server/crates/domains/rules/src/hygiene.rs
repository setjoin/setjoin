//! Read-only filing suggestions from already authorized mailbox evidence.
//! Callers supply normalized sender and List-ID values from a single snapshot.
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use setjoin_contracts::ids::{MailboxId, MessageId};
use setjoin_edge_contract::generated::{
    RuleAction, RuleConditionLeaf, RuleConditionProgram, RuleConditionValue, RuleReplayInput,
    RuleReplayResult,
};

use crate::input;

const TRIAGE_THRESHOLD: usize = 3;
const NOISE_THRESHOLD: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Subject<'a> {
    ListId(&'a str),
    FromAddr(&'a str),
    SenderDomain(&'a str),
}

pub type Dismissals<'a> = BTreeSet<(MailboxId, Subject<'a>)>;

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub mailbox: MailboxId,
    pub id: MessageId,
    pub received_at: SystemTime,
    pub list_id: Option<&'a str>,
    pub from_addr: &'a str,
}

type MessageKey = (MessageId, SystemTime);

impl<'a> Message<'a> {
    fn key(self) -> MessageKey {
        (self.id, self.received_at)
    }

    fn subjects(self) -> impl Iterator<Item = Subject<'a>> {
        let list = self
            .list_id
            .filter(|id| valid_token(id))
            .map(Subject::ListId);
        let domain = sender_domain(self.from_addr);
        [
            list,
            domain.map(|_| Subject::FromAddr(self.from_addr)),
            domain.map(Subject::SenderDomain),
        ]
        .into_iter()
        .flatten()
    }

    fn dismissed(self, dismissals: &Dismissals<'_>) -> bool {
        self.subjects()
            .any(|key| dismissals.contains(&(self.mailbox, key)))
    }
}

fn sender_domain(address: &str) -> Option<&str> {
    let (local, domain) = address.split_once('@')?;
    (valid_token(local) && valid_token(domain) && !domain.contains('@')).then_some(domain)
}

fn covers_dismissed_sender(mailbox: MailboxId, domain: &str, dismissals: &Dismissals<'_>) -> bool {
    dismissals.iter().any(|(owner, key)| {
        *owner == mailbox
            && matches!(key, Subject::FromAddr(addr) if sender_domain(addr) == Some(domain))
    })
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && !value.contains(['<', '>'])
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn recent(as_of: SystemTime, at: SystemTime, days: u64) -> bool {
    as_of
        .duration_since(at)
        .is_ok_and(|age| age <= Duration::from_secs(days * 86_400))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Organization<'a> {
    MoveTo(&'a str),
    Archive,
    Tag(&'a str),
}

impl Organization<'_> {
    fn action(self) -> Option<RuleAction> {
        let (kind, key, target) = match self {
            Self::MoveTo(folder) if !folder.trim().eq_ignore_ascii_case("archive") => {
                ("move_to", "folder", folder)
            }
            Self::MoveTo(_) => return None,
            Self::Archive => {
                return Some(RuleAction {
                    r#type: "archive".into(),
                    params: None,
                })
            }
            Self::Tag(tag) => ("categorize", "category", tag),
        };
        if target.trim().is_empty() || target.contains('\0') {
            return None;
        }
        Some(RuleAction {
            r#type: kind.into(),
            params: Some([(key.into(), target.into())].into()),
        })
    }
}

/// One explicit manual action. Exclude delivery rules and automated sweeps.
#[derive(Clone, Copy)]
pub struct ManualEvent<'a> {
    pub message: Message<'a>,
    pub at: SystemTime,
    pub action: Organization<'a>,
}

pub struct Probes {
    mailbox: MailboxId,
    as_of: SystemTime,
    inputs: Vec<RuleReplayInput>,
}

/// Count a message once per shared identifier for the same filing action.
/// The trigger counts whether or not it is already present in history.
pub fn triage(
    as_of: SystemTime,
    trigger: ManualEvent<'_>,
    history: &[ManualEvent<'_>],
    dismissals: &Dismissals<'_>,
) -> Option<Probes> {
    let message = trigger.message;
    if !recent(as_of, trigger.at, 14)
        || trigger.at < message.received_at
        || message.dismissed(dismissals)
    {
        return None;
    }
    let mut groups = message
        .subjects()
        .filter(|s| !matches!(s, Subject::SenderDomain(_)))
        .map(|subject| (subject, BTreeSet::from([message.key()])))
        .collect::<Vec<_>>();
    for event in history {
        if event.message.mailbox != message.mailbox
            || event.action != trigger.action
            || event.at > trigger.at
            || event.message.received_at > event.at
            || !recent(as_of, event.at, 14)
        {
            continue;
        }
        for (subject, distinct) in &mut groups {
            if event.message.subjects().any(|s| s == *subject) {
                // An opt-out later in the history must veto the group even
                // when three earlier messages have already qualified.
                if event.message.dismissed(dismissals) {
                    return None;
                }
                if distinct.len() < TRIAGE_THRESHOLD {
                    distinct.insert(event.message.key());
                }
            }
        }
    }
    if !groups.iter().any(|(_, ids)| ids.len() == TRIAGE_THRESHOLD) {
        return None;
    }

    let actions = vec![trigger.action.action()?];
    let action_bytes = input::json(&actions).ok()?.len();
    let mut inputs = Vec::new();
    for subject in message.subjects() {
        let (field, value) = match subject {
            Subject::ListId(value) => ("list_id", value),
            Subject::FromAddr(value) => ("from_addr", value),
            Subject::SenderDomain(value) => {
                // The domain may cover an opted-out sender absent from the filing history.
                if covers_dismissed_sender(message.mailbox, value, dismissals) {
                    continue;
                }
                ("sender_domain", value)
            }
        };
        let conditions = RuleConditionProgram::RuleConditionLeaf(RuleConditionLeaf {
            field: field.into(),
            op: "equals".into(),
            value: Some(RuleConditionValue::String(value.into())),
        });
        input::validate_personal_program_size(input::json(&conditions).ok()?.len(), action_bytes)
            .ok()?;
        inputs.push(RuleReplayInput {
            conditions,
            actions: actions.clone(),
        });
    }
    Some(Probes {
        mailbox: message.mailbox,
        as_of,
        inputs,
    })
}

/// A completed personal replay for the exact program and snapshot.
/// Missing or timed-out probes must never be replaced with a zero-count result.
#[derive(Clone, Copy)]
pub struct Replay<'a> {
    pub mailbox: MailboxId,
    pub as_of: SystemTime,
    pub days: u16,
    pub input: &'a RuleReplayInput,
    pub result: &'a RuleReplayResult,
}

impl Probes {
    pub fn inputs(&self) -> &[RuleReplayInput] {
        &self.inputs
    }

    /// Inspect an ordered prefix of completed probes. An invalid result
    /// stops fallback. The returned draft still requires human confirmation.
    pub fn suggestion(&self, reports: &[Replay<'_>]) -> Option<&RuleReplayInput> {
        if reports.len() > self.inputs.len() {
            return None;
        }
        // The reducer selects the recent population before testing any predicate.
        let total_scanned = reports.first()?.result.total_scanned;
        let mut suggestion = None;
        for (input, report) in self.inputs.iter().zip(reports) {
            if report.mailbox != self.mailbox
                || report.as_of != self.as_of
                || report.days != 90
                || report.input != input
                || report.result.total_scanned != total_scanned
                || !complete(report.result)
            {
                return None;
            }
            if suggestion.is_none()
                && report.result.hurt_count == 0
                && report.result.match_count > 0
            {
                suggestion = Some(input);
            }
        }
        suggestion
    }
}

// Mirror public.rule_personal_replay's count relationships and sample caps.
fn complete(result: &RuleReplayResult) -> bool {
    (0..=1000).contains(&result.total_scanned)
        && (0..=result.total_scanned).contains(&result.match_count)
        && (0..=result.match_count).contains(&result.hurt_count)
        && result.sample_matches.len() == result.match_count.min(25) as usize
        && result.hurt_matches.len() == result.hurt_count.min(25) as usize
        && result.suggested_exception.is_some() == (result.hurt_count > 0)
}

/// Include all recent deliveries, even ordinary mail from a bulk sender.
/// Engagement signals reflect the full window, including later mark-unread.
#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    pub message: Message<'a>,
    pub bulk: bool,
    pub opened: bool,
    pub read: bool,
    pub replied: bool,
    pub safe_sender: bool,
    pub contact: bool,
    pub vip: bool,
}

#[derive(Default)]
struct Group {
    matches: BTreeSet<MessageKey>,
    excluded: bool,
}

/// Emit eligible list and bulk sender groups in stable order. Continue
/// checking exclusions after a group has enough messages to qualify.
pub fn low_engagement<'a>(
    mailbox: MailboxId,
    as_of: SystemTime,
    deliveries: &[Delivery<'a>],
    dismissals: &Dismissals<'_>,
) -> Vec<Subject<'a>> {
    let mut groups = BTreeMap::<_, Group>::new();
    for row in deliveries {
        let message = row.message;
        if message.mailbox != mailbox || !recent(as_of, message.received_at, 30) {
            continue;
        }
        let exclude = row.opened
            || row.read
            || row.replied
            || row.safe_sender
            || row.contact
            || row.vip
            || message.dismissed(dismissals);
        for subject in message.subjects() {
            let eligible = match subject {
                Subject::ListId(_) => true,
                Subject::FromAddr(_) => row.bulk,
                Subject::SenderDomain(_) => continue,
            };
            let group = groups.entry(subject).or_default();
            group.excluded |= exclude;
            if eligible && !group.excluded && group.matches.len() < NOISE_THRESHOLD {
                group.matches.insert(message.key());
            }
        }
    }
    groups
        .into_iter()
        .filter_map(|(subject, group)| {
            (!group.excluded && group.matches.len() == NOISE_THRESHOLD).then_some(subject)
        })
        .collect()
}

#[cfg(test)]
mod tests;
