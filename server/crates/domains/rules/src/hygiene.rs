//! Read-only filing suggestions from already authorized mailbox evidence.
//! Callers supply normalized sender and List-ID values from a single snapshot.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use setjoin_contracts::ids::{MailboxId, MessageId};
use setjoin_edge_contract::generated::{
    RuleAction, RuleConditionLeaf, RuleConditionProgram, RuleConditionValue, RuleReplayInput,
    RuleReplayResult,
};

use crate::input;

pub mod review;

/// Per collection. Never truncate a snapshot: the last row may veto a group.
pub const MAX_ROWS: usize = 4096;
const TRIAGE_THRESHOLD: usize = 3;
const NOISE_THRESHOLD: usize = 5;
const TRIAGE_WINDOW: Duration = Duration::from_secs(1_209_600); // 14 days
const NOISE_WINDOW: Duration = Duration::from_secs(2_592_000); // 30 days
const REPLAY_DAYS: u16 = 90;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Subject<'a> {
    ListId(&'a str),
    FromAddr(&'a str),
    SenderDomain(&'a str),
}

impl<'a> Subject<'a> {
    fn valid(self) -> bool {
        match self {
            Self::ListId(id) => valid_list(id),
            Self::FromAddr(addr) => sender_domain(addr).is_some(),
            Self::SenderDomain(domain) => valid_domain(domain),
        }
    }

    fn predicate(self) -> (&'static str, &'a str) {
        match self {
            Self::ListId(value) => ("list_id", value),
            Self::FromAddr(value) => ("from_addr", value),
            Self::SenderDomain(value) => ("sender_domain", value),
        }
    }
}

pub type Dismissals<'a> = BTreeSet<(MailboxId, Subject<'a>)>;

#[derive(Clone, Copy, PartialEq, Eq)]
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

    fn valid(self, mailbox: MailboxId) -> bool {
        self.mailbox == mailbox
            && self.list_id.is_none_or(valid_list)
            && sender_domain(self.from_addr).is_some()
    }

    fn subjects(self) -> impl Iterator<Item = Subject<'a>> {
        let list = self.list_id.map(Subject::ListId);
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
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64 && dot_atom(local) && valid_domain(domain)).then_some(domain)
}

// Require canonical keys. Mixed case must never bypass a dismissal or split
// one sender's engagement across multiple buckets.
fn dot_atom(value: &str) -> bool {
    value.split('.').all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
            })
    })
}

fn valid_list(value: &str) -> bool {
    value.len() <= 255 && dot_atom(value)
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_dismissals(dismissals: &Dismissals<'_>) -> bool {
    dismissals.len() <= MAX_ROWS && dismissals.iter().all(|(_, key)| key.valid())
}

fn covers_dismissed_sender(mailbox: MailboxId, domain: &str, dismissals: &Dismissals<'_>) -> bool {
    dismissals.iter().any(|(owner, key)| {
        *owner == mailbox
            && matches!(key, Subject::FromAddr(addr) if sender_domain(addr) == Some(domain))
    })
}

fn parse_utc_micros_time(at: &str) -> Option<SystemTime> {
    let p = setjoin_contracts::rfc3339::parse_strict(at)?;
    if p.offset_secs != 0 {
        return None;
    }
    let y = i64::from(p.year) - i64::from(p.month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(p.month);
    let d = i64::from(p.day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs =
        days * 86_400 + i64::from(p.hour) * 3600 + i64::from(p.minute) * 60 + i64::from(p.second);
    let micros = i128::from(secs) * 1_000_000 + i128::from(p.nanosecond / 1_000);
    let offset = Duration::from_micros(u64::try_from(micros.unsigned_abs()).ok()?);
    if micros < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(offset)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(offset)
    }
}

fn recent(as_of: SystemTime, at: SystemTime, window: Duration) -> bool {
    as_of.duration_since(at).is_ok_and(|age| age <= window)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Organization<'a> {
    MoveTo(&'a str),
    Archive,
    Tag(&'a str),
}

impl Organization<'_> {
    fn valid(self) -> bool {
        let target = match self {
            Self::Archive => return true,
            Self::MoveTo(target) | Self::Tag(target) => target,
        };
        (1..=255).contains(&target.len())
            && target.trim() == target
            && !target.chars().any(char::is_control)
            && !(matches!(self, Self::MoveTo(_)) && target.eq_ignore_ascii_case("archive"))
    }

    fn action(self) -> Option<RuleAction> {
        if !self.valid() {
            return None;
        }
        let (kind, key, target) = match self {
            Self::MoveTo(folder) => ("move_to", "folder", folder),
            Self::Archive => {
                return Some(RuleAction {
                    r#type: "archive".into(),
                    params: None,
                })
            }
            Self::Tag(tag) => ("categorize", "category", tag),
        };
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
    dismissed_senders: BTreeSet<String>,
}

fn dismissed_senders(mailbox: MailboxId, dismissals: &Dismissals<'_>) -> BTreeSet<String> {
    dismissals
        .iter()
        .filter(|(owner, _)| *owner == mailbox)
        .filter_map(|(_, key)| match key {
            Subject::FromAddr(value) | Subject::SenderDomain(value) => Some((*value).to_owned()),
            Subject::ListId(_) => None,
        })
        .collect()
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
    if history.len() > MAX_ROWS
        || !valid_dismissals(dismissals)
        || !message.valid(message.mailbox)
        || !recent(as_of, trigger.at, TRIAGE_WINDOW)
        || trigger.at < message.received_at
        || message.dismissed(dismissals)
    {
        return None;
    }
    let action = trigger.action.action()?;
    let mut seen = BTreeMap::from([(message.key(), message)]);
    let mut groups = message
        .subjects()
        .filter(|s| !matches!(s, Subject::SenderDomain(_)))
        .map(|subject| (subject, BTreeSet::from([message.key()])))
        .collect::<Vec<_>>();
    for event in history {
        if !event.message.valid(message.mailbox)
            || !event.action.valid()
            || event.at > trigger.at
            || event.message.received_at > event.at
            || seen
                .insert(event.message.key(), event.message)
                .is_some_and(|prior| prior != event.message)
        {
            return None;
        }
        if event.action != trigger.action || !recent(as_of, event.at, TRIAGE_WINDOW) {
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

    let mut inputs = Vec::new();
    for subject in message.subjects() {
        if let Subject::SenderDomain(domain) = subject {
            // The domain may cover an opted-out sender absent from the filing history.
            if covers_dismissed_sender(message.mailbox, domain, dismissals) {
                continue;
            }
        }
        inputs.push(probe(subject, action.clone())?);
    }
    Some(Probes {
        mailbox: message.mailbox,
        as_of,
        inputs,
        dismissed_senders: dismissed_senders(message.mailbox, dismissals),
    })
}

fn probe(subject: Subject<'_>, action: RuleAction) -> Option<RuleReplayInput> {
    let (field, value) = subject.predicate();
    let conditions = RuleConditionProgram::RuleConditionLeaf(RuleConditionLeaf {
        field: field.into(),
        op: "equals".into(),
        value: Some(RuleConditionValue::String(value.into())),
    });
    let actions = vec![action];
    input::validate_personal_program_size(
        input::json(&conditions).ok()?.len(),
        input::json(&actions).ok()?.len(),
    )
    .ok()?;
    Some(RuleReplayInput {
        conditions,
        actions,
    })
}

fn predicate(input: &RuleReplayInput) -> Option<(&str, &str)> {
    let RuleConditionProgram::RuleConditionLeaf(leaf) = &input.conditions else {
        return None;
    };
    let Some(RuleConditionValue::String(value)) = &leaf.value else {
        return None;
    };
    Some((&leaf.field, value))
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

    fn list_respects_dismissals(&self, result: &RuleReplayResult) -> bool {
        if self.dismissed_senders.is_empty() {
            return true;
        }
        // A shared list can include an opted-out sender beyond the sample cap.
        usize::try_from(result.match_count).ok() == Some(result.sample_matches.len())
            && result.sample_matches.iter().all(|row| {
                !self.dismissed_senders.contains(&row.from_addr)
                    && sender_domain(&row.from_addr)
                        .is_some_and(|domain| !self.dismissed_senders.contains(domain))
            })
    }

    /// Inspect an ordered prefix of completed probes. An invalid result
    /// stops fallback. The returned draft still requires human confirmation.
    pub fn suggestion(&self, reports: &[Replay<'_>]) -> Option<&RuleReplayInput> {
        if reports.len() > self.inputs.len() {
            return None;
        }
        // The reducer selects the recent population before testing any predicate.
        let total_scanned = reports.first()?.result.total_scanned;
        let mut population = ReplayPopulation::default();
        let mut suggestion = None;
        for (input, report) in self.inputs.iter().zip(reports) {
            if report.mailbox != self.mailbox
                || report.as_of != self.as_of
                || report.days != REPLAY_DAYS
                || report.input != input
                || report.result.total_scanned != total_scanned
                || !complete(input, report.result, self.as_of, &mut population)
            {
                return None;
            }
            if suggestion.is_none()
                && report.result.hurt_count == 0
                && report.result.match_count > 0
                && (predicate(input)?.0 != "list_id"
                    || self.list_respects_dismissals(report.result))
            {
                suggestion = Some(input);
            }
        }
        let protected = i32::try_from(population.protected.len()).ok()?;
        let unprotected = i32::try_from(population.confirmed_unprotected.len()).ok()?;
        let mut min_protected = protected;
        let mut min_unprotected = unprotected;
        // Every observed sender is known across probes. Beyond the sample cap,
        // unseen hits for the exact address must also fit in its domain.
        let unobserved = usize::try_from(total_scanned)
            .ok()?
            .checked_sub(population.headers.len())?;
        let mut unseen_address = 0;
        let mut address_hurt = 0;
        let mut address_safe = 0;
        for report in reports {
            let (field, value) = predicate(report.input)?;
            let hurt = report.result.hurt_count;
            let safe = report.result.match_count - hurt;
            // Sender predicates cover every observed matching address, even
            // beyond the sample cap. List membership is only known for hits.
            let mut known = 0;
            let mut known_protected = 0;
            let mut known_unprotected = 0;
            for (&key, (from, _)) in &population.headers {
                let matches = match field {
                    "list_id" => {
                        report
                            .result
                            .sample_matches
                            .iter()
                            .any(|row| (row.message_id, &row.received_at) == key)
                            || report
                                .result
                                .hurt_matches
                                .iter()
                                .any(|row| (row.message_id, &row.received_at) == key)
                    }
                    "from_addr" => from.as_str() == value,
                    "sender_domain" => sender_domain(from) == Some(value),
                    _ => return None,
                };
                if matches {
                    known += 1;
                    known_protected += i32::from(population.protected.contains(&key));
                    known_unprotected += i32::from(population.confirmed_unprotected.contains(&key));
                }
            }
            // Subtract confirmed hits once. The domain must still cover the
            // exact sender's remainder in addition to confirmed sibling hits.
            let remaining_hurt = hurt - known_protected;
            let remaining_safe = safe - known_unprotected;
            if remaining_hurt < address_hurt || remaining_safe < address_safe {
                return None;
            }
            if field == "list_id" {
                min_protected = min_protected.max(hurt);
                min_unprotected = min_unprotected.max(safe);
                continue;
            }
            min_protected = min_protected.max(protected + remaining_hurt);
            min_unprotected = min_unprotected.max(unprotected + remaining_safe);
            let unseen = usize::try_from(report.result.match_count)
                .ok()?
                .checked_sub(known)?;
            if unseen > unobserved || unseen < unseen_address {
                return None;
            }
            if field == "from_addr" {
                unseen_address = unseen;
                address_hurt = remaining_hurt;
                address_safe = remaining_safe;
            }
        }
        if min_protected + min_unprotected > total_scanned {
            return None;
        }
        suggestion
    }
}

type ReplayKey<'a> = (i64, &'a String);

#[derive(Default)]
struct ReplayPopulation<'a> {
    headers: BTreeMap<ReplayKey<'a>, (&'a String, &'a String)>,
    protected: BTreeSet<ReplayKey<'a>>,
    confirmed_unprotected: BTreeSet<ReplayKey<'a>>,
}

// Mirror public.rule_personal_replay's count relationships and sample caps.
fn complete<'a>(
    input: &RuleReplayInput,
    result: &'a RuleReplayResult,
    as_of: SystemTime,
    population: &mut ReplayPopulation<'a>,
) -> bool {
    use setjoin_edge_contract::generated::{RuleConditionNode, RuleConditionOperator};

    if !(0..=1000).contains(&result.total_scanned)
        || !(0..=result.total_scanned).contains(&result.match_count)
        || !(0..=result.match_count).contains(&result.hurt_count)
        || usize::try_from(result.match_count.min(25)).ok() != Some(result.sample_matches.len())
        || usize::try_from(result.hurt_count.min(25)).ok() != Some(result.hurt_matches.len())
    {
        return false;
    }
    if let Some(group) = &result.suggested_exception {
        if result.hurt_count == 0
            || group.operator != Some(RuleConditionOperator::Not)
            || !matches!(group.conditions.as_slice(), [RuleConditionNode::RuleConditionLeaf(leaf)]
                if leaf.field == "protected" && leaf.op == "is_true" && leaf.value.is_none())
        {
            return false;
        }
    } else if result.hurt_count != 0 {
        return false;
    }

    let Some((field, value)) = predicate(input) else {
        return false;
    };
    let valid_header = |id: i64, at: &str, from: &str, subject: &str| {
        id > 0
            && at.len() == 27
            && at.ends_with('Z')
            && parse_utc_micros_time(at).is_some_and(|time| {
                let window = Duration::from_secs(u64::from(REPLAY_DAYS) * 86_400);
                recent(as_of, time, window)
            })
            && subject.len() <= 3992 // At most 998 four-byte UTF-8 characters.
            && subject.chars().count() <= 998
            && !subject.contains(['\r', '\n', '\0'])
            && sender_domain(from).is_some_and(|domain| match field {
                "list_id" => true,
                "from_addr" => from == value,
                "sender_domain" => domain == value,
                _ => false,
            })
    };
    let mut samples = BTreeMap::new();
    for row in &result.sample_matches {
        if !valid_header(
            row.message_id,
            &row.received_at,
            &row.from_addr,
            &row.subject,
        ) || samples
            .insert(
                (row.message_id, &row.received_at),
                (&row.from_addr, &row.subject),
            )
            .is_some()
        {
            return false;
        }
    }
    let mut collisions = BTreeSet::new();
    for row in &result.hurt_matches {
        let key = (row.message_id, &row.received_at);
        if !valid_header(
            row.message_id,
            &row.received_at,
            &row.from_addr,
            &row.subject,
        ) || !collisions.insert(key)
            || !(1..=4).contains(&row.reasons.len())
            || row
                .reasons
                .iter()
                .any(|reason| row.reasons.iter().filter(|other| *other == reason).count() != 1)
        {
            return false;
        }
        let header = (&row.from_addr, &row.subject);
        if samples
            .insert(key, header)
            .is_some_and(|prior| prior != header)
        {
            return false;
        }
    }
    if !usize::try_from(result.match_count).is_ok_and(|count| samples.len() <= count) {
        return false;
    }
    // Absence from a truncated HURT sample proves nothing about protection.
    let all_collisions = usize::try_from(result.hurt_count).ok() == Some(collisions.len());
    for (key, header) in samples {
        if population
            .headers
            .insert(key, header)
            .is_some_and(|prior| prior != header)
        {
            return false;
        }
        if collisions.contains(&key) {
            population.protected.insert(key);
        } else if all_collisions {
            population.confirmed_unprotected.insert(key);
        }
    }
    population
        .protected
        .is_disjoint(&population.confirmed_unprotected)
        && usize::try_from(result.total_scanned)
            .is_ok_and(|count| population.headers.len() <= count)
}

/// Include all recent deliveries, even ordinary mail from a bulk sender.
/// Engagement signals reflect the full window, including later mark-unread.
#[derive(Clone, Copy, PartialEq, Eq)]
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
    if deliveries.len() > MAX_ROWS || !valid_dismissals(dismissals) {
        return Vec::new();
    }
    let mut seen = BTreeMap::new();
    let mut groups = BTreeMap::<_, Group>::new();
    let mut engaged = BTreeSet::new();
    for row in deliveries {
        let message = row.message;
        if !message.valid(mailbox)
            || message.received_at > as_of
            || seen
                .insert(message.key(), row)
                .is_some_and(|prior| prior != row)
        {
            return Vec::new();
        }
        if !recent(as_of, message.received_at, NOISE_WINDOW) {
            continue;
        }
        let protected =
            row.opened || row.read || row.replied || row.safe_sender || row.contact || row.vip;
        if protected {
            engaged.insert(message.from_addr);
        }
        let exclude = protected || message.dismissed(dismissals);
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
    for row in deliveries {
        let message = row.message;
        let Some(id) = message.list_id else {
            continue;
        };
        if engaged.contains(message.from_addr) && recent(as_of, message.received_at, NOISE_WINDOW) {
            groups.remove(&Subject::ListId(id));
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
