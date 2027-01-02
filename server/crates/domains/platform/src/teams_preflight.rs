//! H03 Stage A (#1046). Inventory one decoded source snapshot in memory.
//! The host supplies the authorized tenant, source coverage and effective file
//! ACLs independently of client visibility. No grants, sends or import writes.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ID_BYTES: usize = 256;
/// Includes nested rows and the reader checks for every occurrence of a file.
pub const MAX_ROWS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Id<'a> {
    pub tenant_id: i64,
    pub value: &'a str,
}

/// Unix milliseconds, inclusive join and exclusive leave. None means still joined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Period<'a> {
    pub member: Id<'a>,
    pub joined_at: u64,
    pub left_at: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Team<'a> {
    pub id: Id<'a>,
    pub members: &'a [Period<'a>],
    pub channels: &'a [Channel<'a>],
    /// Coverage of the team roster and channel listing.
    pub complete: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum ChannelKind<'a> {
    Standard,
    Private(&'a [Period<'a>]),
}

#[derive(Clone, Copy, Debug)]
pub struct Channel<'a> {
    pub id: Id<'a>,
    pub kind: ChannelKind<'a>,
    /// Coverage of channel metadata and membership, independent of history.
    pub complete: bool,
    pub history: HistoryEvidence,
    pub messages: &'a [Message<'a>],
}

#[derive(Clone, Copy, Debug)]
pub enum HistoryEvidence {
    Unreadable,
    NotCollected,
    Partial,
    /// Authoritative count at the same checkpoint, never a client page length.
    SourceCount(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    pub id: Id<'a>,
    pub original_author: Option<Id<'a>>,
    pub sent_at: u64,
    pub files: &'a [Id<'a>],
    /// Coverage of this message and its reference list.
    pub complete: bool,
}

impl Message<'_> {
    fn fully_collected(&self) -> bool {
        self.complete && self.original_author.is_some()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SourceFile<'a> {
    pub id: Id<'a>,
    /// Effective source readers including inherited restrictions. None means unknown.
    pub readers: Option<&'a [Id<'a>]>,
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageState {
    Unreadable,
    NotCollected,
    Partial,
    VerifiedEmpty,
    Collected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Inventoried,
    RetainAtSource,
}

impl Disposition {
    fn for_coverage(complete: bool) -> Self {
        if complete {
            Self::Inventoried
        } else {
            Self::RetainAtSource
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct TeamReport<'a> {
    pub id: Id<'a>,
    pub members: &'a [Period<'a>],
    pub standard: Vec<ChannelReport<'a>>,
    pub private: Vec<ChannelReport<'a>>,
    pub disposition: Disposition,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ChannelReport<'a> {
    pub id: Id<'a>,
    pub members: &'a [Period<'a>],
    pub state: MessageState,
    pub messages: Vec<MessageReport<'a>>,
    pub disposition: Disposition,
}

impl ChannelReport<'_> {
    /// A page length is not a history count when coverage is incomplete.
    pub fn verified_message_count(&self) -> Option<usize> {
        match self.state {
            MessageState::VerifiedEmpty => Some(0),
            MessageState::Collected => Some(self.messages.len()),
            MessageState::Unreadable | MessageState::NotCollected | MessageState::Partial => None,
        }
    }
}

/// Provenance only. No principal, delegation or send-as capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attribution<'a> {
    Historical(Id<'a>),
    Unknown,
}

#[derive(Debug, Eq, PartialEq)]
pub struct MessageReport<'a> {
    pub id: Id<'a>,
    pub author: Attribution<'a>,
    pub sent_at: u64,
    pub files: Vec<FileReference<'a>>,
    pub disposition: Disposition,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FileReference<'a> {
    pub id: Id<'a>,
    pub original_readers: Option<&'a [Id<'a>]>,
    /// Upper bound for this occurrence only. Never a live access decision.
    pub eligible_readers: Vec<Id<'a>>,
    pub disposition: Disposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTenant,
    InvalidId,
    DuplicateId,
    LimitExceeded,
    InvalidPeriod,
    OutsideMembership,
    InconsistentHistory,
}

struct Batch<'a> {
    tenant_id: i64,
    remaining: usize,
    files: BTreeMap<Id<'a>, SourceFile<'a>>,
    channels: BTreeSet<Id<'a>>,
}

impl<'a> Batch<'a> {
    fn charge(&mut self, rows: usize) -> Result<(), Error> {
        self.remaining = self
            .remaining
            .checked_sub(rows)
            .ok_or(Error::LimitExceeded)?;
        Ok(())
    }

    fn check(&self, id: Id<'_>) -> Result<(), Error> {
        if id.tenant_id != self.tenant_id {
            return Err(Error::InvalidTenant);
        }
        let value = id.value;
        if value.is_empty()
            || value.len() > MAX_ID_BYTES
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(Error::InvalidId);
        }
        Ok(())
    }

    fn unique(&self, seen: &mut BTreeSet<Id<'a>>, id: Id<'a>) -> Result<(), Error> {
        self.check(id)?;
        if !seen.insert(id) {
            return Err(Error::DuplicateId);
        }
        Ok(())
    }

    fn catalog(&mut self, files: &[SourceFile<'a>]) -> Result<(), Error> {
        self.charge(files.len())?;
        for &file in files {
            self.check(file.id)?;
            if self.files.insert(file.id, file).is_some() {
                return Err(Error::DuplicateId);
            }
            if let Some(readers) = file.readers {
                self.charge(readers.len())?;
                let mut seen = BTreeSet::new();
                for &reader in readers {
                    self.unique(&mut seen, reader)?;
                }
            }
        }
        Ok(())
    }
}

/// Keep the original periods in the report. Coalesce adjacent intervals only
/// in the lookup index so a private period may span a seamless team rejoin.
#[derive(Default)]
struct Roster<'a>(BTreeMap<(Id<'a>, u64), Period<'a>>);

impl<'a> Roster<'a> {
    fn build(
        batch: &mut Batch<'a>,
        periods: &[Period<'a>],
        parent: Option<&Self>,
    ) -> Result<Self, Error> {
        batch.charge(periods.len())?;
        for period in periods {
            batch.check(period.member)?;
            if period.left_at.is_some_and(|end| end <= period.joined_at) {
                return Err(Error::InvalidPeriod);
            }
            if parent.is_some_and(|team| !team.covers(*period)) {
                return Err(Error::OutsideMembership);
            }
        }
        let mut sorted = periods.to_vec();
        sorted.sort_unstable_by_key(|p| (p.member, p.joined_at));
        let mut roster = Self::default();
        for period in sorted {
            if let Some(mut previous) = roster.0.last_entry().filter(|p| p.key().0 == period.member)
            {
                match previous.get().left_at {
                    Some(end) if end < period.joined_at => {}
                    Some(end) if end == period.joined_at => {
                        previous.get_mut().left_at = period.left_at;
                        continue;
                    }
                    _ => return Err(Error::InvalidPeriod),
                }
            }
            roster.0.insert((period.member, period.joined_at), period);
        }
        Ok(roster)
    }

    fn active(&self, member: Id<'a>, at: u64) -> Option<&Period<'a>> {
        let (_, period) = self.0.range(..=(member, at)).next_back()?;
        (period.member == member && period.left_at.is_none_or(|leave| at < leave)).then_some(period)
    }

    fn covers(&self, period: Period<'a>) -> bool {
        self.active(period.member, period.joined_at)
            .is_some_and(|team| {
                team.left_at
                    .is_none_or(|end| period.left_at.is_some_and(|leave| leave <= end))
            })
    }
}

impl HistoryEvidence {
    fn classify(self, observed: usize) -> Result<MessageState, Error> {
        match self {
            Self::Unreadable if observed == 0 => Ok(MessageState::Unreadable),
            Self::NotCollected if observed == 0 => Ok(MessageState::NotCollected),
            Self::Partial => Ok(MessageState::Partial),
            Self::SourceCount(expected) if observed < expected => Ok(MessageState::Partial),
            Self::SourceCount(0) if observed == 0 => Ok(MessageState::VerifiedEmpty),
            Self::SourceCount(expected) if observed == expected => Ok(MessageState::Collected),
            _ => Err(Error::InconsistentHistory),
        }
    }
}

impl<'a> Batch<'a> {
    fn reference(
        &mut self,
        id: Id<'a>,
        roster: &Roster<'a>,
        sent_at: u64,
        complete: bool,
    ) -> Result<FileReference<'a>, Error> {
        let file = self.files.get(&id).copied();
        let original_readers = file.and_then(|f| f.readers);
        let readers = original_readers.unwrap_or_default();
        self.charge(readers.len())?;
        let verified = complete && original_readers.is_some() && file.is_some_and(|f| f.complete);
        let eligible_readers = if verified {
            readers
                .iter()
                .copied()
                .filter(|&id| roster.active(id, sent_at).is_some())
                .collect()
        } else {
            Vec::new()
        };
        Ok(FileReference {
            id,
            original_readers,
            eligible_readers,
            disposition: Disposition::for_coverage(verified),
        })
    }

    fn message(
        &mut self,
        message: &Message<'a>,
        author_roster: Option<&Roster<'a>>,
        roster: &Roster<'a>,
        roster_complete: bool,
    ) -> Result<MessageReport<'a>, Error> {
        let author = match message.original_author {
            Some(id) => {
                self.check(id)?;
                if author_roster.is_some_and(|r| r.active(id, message.sent_at).is_none()) {
                    return Err(Error::OutsideMembership);
                }
                Attribution::Historical(id)
            }
            None => Attribution::Unknown,
        };
        let complete = roster_complete && message.fully_collected();
        self.charge(message.files.len())?;
        let mut seen = BTreeSet::new();
        let mut files = Vec::new();
        for &id in message.files {
            self.unique(&mut seen, id)?;
            files.push(self.reference(id, roster, message.sent_at, complete)?);
        }
        let disposition = Disposition::for_coverage(
            complete
                && files
                    .iter()
                    .all(|f| f.disposition == Disposition::Inventoried),
        );
        Ok(MessageReport {
            id: message.id,
            author,
            sent_at: message.sent_at,
            files,
            disposition,
        })
    }

    fn team(&mut self, team: &Team<'a>) -> Result<TeamReport<'a>, Error> {
        let team_roster = Roster::build(self, team.members, None)?;
        let mut report = TeamReport {
            id: team.id,
            members: team.members,
            standard: Vec::new(),
            private: Vec::new(),
            disposition: Disposition::for_coverage(team.complete),
        };
        self.charge(team.channels.len())?;
        let mut message_ids = BTreeSet::new();
        for channel in team.channels {
            self.check(channel.id)?;
            if !self.channels.insert(channel.id) {
                return Err(Error::DuplicateId);
            }
            let private_roster;
            let (members, roster, list) = match channel.kind {
                ChannelKind::Standard => (team.members, &team_roster, &mut report.standard),
                ChannelKind::Private(members) => {
                    private_roster =
                        Roster::build(self, members, team.complete.then_some(&team_roster))?;
                    (members, &private_roster, &mut report.private)
                }
            };
            self.charge(channel.messages.len())?;
            let mut state = channel.history.classify(channel.messages.len())?;
            let author_roster = match channel.kind {
                ChannelKind::Private(_) if channel.complete => Some(roster),
                _ => team.complete.then_some(&team_roster),
            };
            let roster_complete = team.complete && channel.complete;
            let mut complete = roster_complete
                && matches!(state, MessageState::Collected | MessageState::VerifiedEmpty);
            let mut messages = Vec::new();
            for message in channel.messages {
                self.unique(&mut message_ids, message.id)?;
                let row = self.message(message, author_roster, roster, roster_complete)?;
                if !message.fully_collected() {
                    state = MessageState::Partial;
                }
                complete &= row.disposition == Disposition::Inventoried;
                messages.push(row);
            }
            if !complete {
                report.disposition = Disposition::RetainAtSource;
            }
            list.push(ChannelReport {
                id: channel.id,
                members,
                state,
                messages,
                disposition: Disposition::for_coverage(complete),
            });
        }
        Ok(report)
    }
}

/// Verify the entire snapshot before returning any inventory. Team and channel
/// IDs are tenant-wide, message IDs are team-wide, file IDs resolve against a
/// single source catalog. Missing file evidence never implies public access.
pub fn verify<'a>(
    tenant_id: i64,
    teams: &[Team<'a>],
    files: &[SourceFile<'a>],
) -> Result<Vec<TeamReport<'a>>, Error> {
    if tenant_id <= 0 {
        return Err(Error::InvalidTenant);
    }
    let mut batch = Batch {
        tenant_id,
        remaining: MAX_ROWS,
        files: BTreeMap::new(),
        channels: BTreeSet::new(),
    };
    batch.charge(teams.len())?;
    batch.catalog(files)?;
    let mut seen = BTreeSet::new();
    let mut reports = Vec::new();
    for team in teams {
        batch.unique(&mut seen, team.id)?;
        reports.push(batch.team(team)?);
    }
    Ok(reports)
}

#[cfg(test)]
mod tests;
