//! A11 (#1057) offline checks for one synthetic, same-tenant Classic scenario.
//! Compare each independent copy against the same fixture. The collector maps
//! identities to stable sample IDs and supplies complete, scoped observations.
//! No client qualification, service registration, authority or delivery here.
#![forbid(unsafe_code)]

use crate::delegate_calendar_acl_guard as acl;
use crate::delegate_inbox_guard as inbox;
use crate::delegate_send_policy::{
    resolve_effective_sender, DelegateSend, LiveDelegation, SendMode,
};
use crate::delegation_drift_diff::Mailbox;
use crate::send_grant_revoke_fence::{GrantChange, GrantState, SendGrantFence};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Digest, MailboxId, MeetingId};
use setjoin_http_wire::ews_availability::BusyStatus;
use setjoin_http_wire::ews_soap::Operation;
use std::num::NonZeroU64;

pub const MAX_OCCURRENCES: usize = 128;
const MAX_WINDOW_MINUTES: u64 = 60_480; // 42 days
const END_MINUTE: u64 = 4_223_371_680; // First minute after 9999-12-31 UTC

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Scope,
    Directory,
    SharedFolder,
    CalendarAccess,
    Window,
    Series,
    Projection,
    Grant,
    Recipient(SendMode),
    Revocation(SendMode),
    ServiceContract,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub address_book: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Person,
    Room,
    Equipment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub mailbox: Mailbox,
    pub address_book: NonZeroU64,
    pub kind: Kind,
    /// Opaque key for the normalized display name, never an identity.
    pub name: NonZeroU64,
}

/// Half-open UTC minutes since the Unix epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub start: u64,
    pub end: u64,
}

impl Window {
    fn contains(self, slot: Self) -> bool {
        self.start <= slot.start && slot.start < slot.end && slot.end <= self.end
    }
}

/// The synthetic series has one attendee and one booked resource. Both show
/// the same occupied intervals. Only the attendee exposes subject and location.
#[derive(Clone, Copy)]
pub struct Occurrence {
    pub original: Window,
    /// None is a confirmed cancellation. A changed interval is a moved instance.
    pub effective: Option<Window>,
    pub status: BusyStatus,
    pub detail_digest: Option<Digest>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Slot {
    pub original_start: u64,
    pub interval: Window,
    pub status: BusyStatus,
    pub detail_digest: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Query {
    pub scope: Scope,
    pub target: Entry,
    pub window: Window,
    pub level: acl::ReadLevel,
}

#[derive(Clone, Copy)]
pub struct View<'a> {
    pub query: Query,
    pub series: MeetingId,
    /// Complete visible rows in original occurrence order, excluding cancellations.
    pub slots: &'a [Slot],
}

/// Trusted sample and independent effective grants at the time of the actions.
/// The two people are the complete expected result for the ambiguous name.
#[derive(Clone, Copy)]
pub struct Fixture<'a> {
    pub scope: Scope,
    pub now: i64,
    pub people: [Entry; 2],
    pub intended: Entry,
    pub resource: Entry,
    pub series: MeetingId,
    pub window: Window,
    pub occurrences: &'a [Occurrence],
    pub attendee_acl: acl::LiveGrant,
    pub resource_acl: acl::LiveGrant,
    pub shared: Mailbox,
    pub folder_acl: inbox::LiveGrant,
    pub delegation: LiveDelegation<'a>,
}

/// The receiver checks the exact attempt at the selected synthetic mailbox.
/// An absent capture must never be converted to confirmed non-delivery.
#[derive(Clone, Copy)]
pub enum Receipt<'a> {
    Delivered {
        from: &'a str,
        sender: Option<&'a str>,
    },
    ConfirmedAbsent,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub session: NonZeroU64,
    pub send: DelegateSend<'a>,
    /// Unique synthetic marker assigned before submission, even on denial.
    pub probe: NonZeroU64,
    /// Marker independently checked at the receiver.
    pub captured_probe: NonZeroU64,
    pub recipient: Mailbox,
    pub receipt: Receipt<'a>,
}

#[derive(Clone, Copy)]
pub struct SendTrial<'a> {
    pub before: Attempt<'a>,
    /// Independent grant history for the exact permission being exercised.
    pub active_epoch: u64,
    pub revoked: DelegateSend<'a>,
    pub revoked_epoch: u64,
    pub after: Attempt<'a>,
    /// Observed server refusal for this grant on the original session.
    pub rejected_as_revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Observations<'a> {
    pub scope: Scope,
    pub matches: [Entry; 2],
    pub selected: Entry,
    pub attendee: View<'a>,
    pub resource: View<'a>,
    /// Scope of the successfully opened shared folder.
    pub opened: inbox::Scope,
    pub on_behalf: SendTrial<'a>,
    pub send_as: SendTrial<'a>,
}

impl Fixture<'_> {
    fn check_directory(&self) -> Result<(), Error> {
        let [first, second] = self.people;
        if self.scope.tenant_id <= 0 || self.shared.tenant_id != self.scope.tenant_id {
            return Err(Error::Scope);
        }
        for entry in [first, second, self.resource] {
            if entry.mailbox.tenant_id != self.scope.tenant_id
                || entry.address_book != self.scope.address_book
                || entry.mailbox == self.shared
            {
                return Err(Error::Scope);
            }
        }
        if first.kind != Kind::Person
            || second.kind != Kind::Person
            || first.name != second.name
            || first.mailbox == second.mailbox
            || !self.people.contains(&self.intended)
            || !matches!(self.resource.kind, Kind::Room | Kind::Equipment)
            || self
                .people
                .iter()
                .any(|p| p.mailbox == self.resource.mailbox)
        {
            return Err(Error::Directory);
        }
        Ok(())
    }

    fn check_query(&self, query: Query) -> Result<(), Error> {
        if query.scope != self.scope {
            return Err(Error::Scope);
        }
        if query.window != self.window
            || self.window.end > END_MINUTE
            || !matches!(
                self.window.end.checked_sub(self.window.start),
                Some(1..=MAX_WINDOW_MINUTES)
            )
        {
            return Err(Error::Window);
        }
        let grant = if query.target == self.intended && query.level == acl::ReadLevel::Limited {
            self.attendee_acl
        } else if query.target == self.resource && query.level == acl::ReadLevel::Availability {
            self.resource_acl
        } else {
            return Err(Error::CalendarAccess);
        };
        let scope = acl::Scope {
            tenant_id: self.scope.tenant_id,
            owner_mailbox_id: query.target.mailbox.mailbox_id.get(),
            delegate_id: self.scope.actor.get(),
        };
        // This fixture contains only ordinary, non-private calendar items.
        let entry = acl::Entry {
            tenant_id: scope.tenant_id,
            owner_mailbox_id: scope.owner_mailbox_id,
            private: false,
        };
        acl::evaluate(
            acl::Context {
                scope,
                is_guest: false,
                now: self.now,
            },
            &[grant],
            acl::Operation::Read {
                entry: Some(entry),
                level: query.level,
            },
        )
        .map_err(|_| Error::CalendarAccess)
    }

    fn check_series(&self, attendee: View<'_>, resource: View<'_>) -> Result<(), Error> {
        self.check_query(attendee.query)?;
        self.check_query(resource.query)?;
        if attendee.query.target != self.intended || resource.query.target != self.resource {
            return Err(Error::CalendarAccess);
        }
        if attendee.series != self.series
            || resource.series != self.series
            || self.occurrences.len() > MAX_OCCURRENCES
            || attendee.slots.len() > MAX_OCCURRENCES
            || resource.slots.len() > MAX_OCCURRENCES
        {
            return Err(Error::Series);
        }
        let mut person = attendee.slots.iter();
        let mut room = resource.slots.iter();
        let mut original_end = self.window.start;
        let mut effective_end = self.window.start;
        let (mut regular, mut moved, mut cancelled) = (false, false, false);
        for item in self.occurrences {
            if !self.window.contains(item.original) || item.original.start < original_end {
                return Err(Error::Series);
            }
            original_end = item.original.end;
            let Some(interval) = item.effective else {
                if item.status != BusyStatus::Free || item.detail_digest.is_some() {
                    return Err(Error::Series);
                }
                cancelled = true;
                continue;
            };
            if !self.window.contains(interval)
                || interval.start < effective_end
                || matches!(item.status, BusyStatus::NoData | BusyStatus::Free)
                || item.detail_digest.is_none_or(|digest| digest.0 == [0; 32])
            {
                return Err(Error::Series);
            }
            effective_end = interval.end;
            regular |= interval == item.original;
            moved |= interval.start != item.original.start;
            let expected = Slot {
                original_start: item.original.start,
                interval,
                status: item.status,
                detail_digest: item.detail_digest,
            };
            let redacted = Slot {
                detail_digest: None,
                ..expected
            };
            if person.next() != Some(&expected) || room.next() != Some(&redacted) {
                return Err(Error::Projection);
            }
        }
        if !(regular && moved && cancelled) {
            return Err(Error::Series);
        }
        if person.next().is_some() || room.next().is_some() {
            return Err(Error::Projection);
        }
        Ok(())
    }

    fn check_send(&self, mode: SendMode, trial: SendTrial<'_>) -> Result<(), Error> {
        let before = trial.before;
        let after = trial.after;
        if before.send.actor_id != self.scope.actor
            || before.send.mailbox_id != self.shared.mailbox_id
            || before.send.mode != mode
            || before.send.grant_instance.len() > 45
            || after.send.grant_instance.len() > 45
        {
            return Err(Error::Grant);
        }
        let expected = resolve_effective_sender(before.send, Some(self.delegation))
            .map_err(|_| Error::Grant)?;
        let Receipt::Delivered { from, sender } = before.receipt else {
            return Err(Error::Recipient(mode));
        };
        if before.recipient != self.intended.mailbox
            || before.captured_probe != before.probe
            || from.len() > 254
            || sender.is_some_and(|address| address.len() > 254)
            || from != expected.from()
            || sender != expected.sender()
        {
            return Err(Error::Recipient(mode));
        }
        if trial.revoked.grant_instance.len() > 45
            || trial.revoked != before.send
            || after.session != before.session
            || after.send != before.send
            || after.probe == before.probe
            || after.captured_probe != after.probe
            || after.recipient != before.recipient
            || !trial.rejected_as_revoked
            || !matches!(after.receipt, Receipt::ConfirmedAbsent)
        {
            return Err(Error::Revocation(mode));
        }
        SendGrantFence::new(before.send, trial.active_epoch, GrantState::Active)
            .and_then(|active| active.advance(trial.revoked_epoch, GrantChange::Revoke))
            .map(|_| ())
            .map_err(|_| Error::Revocation(mode))
    }

    /// Success means only that this complete synthetic observation matches.
    pub fn verify(&self, observed: Observations<'_>) -> Result<(), Error> {
        self.check_directory()?;
        if observed.scope != self.scope {
            return Err(Error::Scope);
        }
        let [first, second] = self.people;
        if observed.selected != self.intended
            || (observed.matches != self.people && observed.matches != [second, first])
        {
            return Err(Error::Directory);
        }
        self.check_series(observed.attendee, observed.resource)?;
        let opened = observed.opened;
        if opened.delegate.tenant_id != self.scope.tenant_id
            || opened.delegate.actor_id != self.scope.actor.get()
            || opened.folder.mailbox_id != self.shared.mailbox_id.get()
            || inbox::evaluate(opened, Some(&self.folder_acl), inbox::Operation::ViewFolder).outcome
                != inbox::Outcome::Allowed
        {
            return Err(Error::SharedFolder);
        }
        let grant_id = |value: Option<&str>| {
            value
                .filter(|id| id.len() <= 45)
                .and_then(parse_nonzero_uuid)
                .ok_or(Error::Grant)
        };
        let live = self.delegation;
        if grant_id(live.send_as)? == grant_id(live.send_on_behalf)?
            || live.actor_address.len() > 254
            || live.mailbox_address.len() > 254
            || !live.actor_address.ends_with(".test")
            || !live.mailbox_address.ends_with(".test")
            || live
                .actor_address
                .eq_ignore_ascii_case(live.mailbox_address)
        {
            return Err(Error::Grant);
        }
        let behalf_probes = [
            observed.on_behalf.before.probe,
            observed.on_behalf.after.probe,
        ];
        if behalf_probes.contains(&observed.send_as.before.probe)
            || behalf_probes.contains(&observed.send_as.after.probe)
        {
            return Err(Error::Scope);
        }
        self.check_send(SendMode::SendOnBehalf, observed.on_behalf)?;
        self.check_send(SendMode::SendAs, observed.send_as)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    Existing,
    /// Reference to a sanitized trace demonstrating the missing operation.
    Missing(AvailabilityContract),
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityContract {
    pub query: Query,
    pub trace: NonZeroU64,
}

/// Plan only a scoped GetUserAvailability read. A missing service operation
/// cannot compensate for an absent calendar grant or justify delegate writes.
pub fn plan_extra_contract(
    fixture: &Fixture<'_>,
    query: Query,
    operation: Operation,
    coverage: Coverage,
) -> Result<Option<AvailabilityContract>, Error> {
    fixture.check_directory()?;
    fixture.check_query(query)?;
    if operation != Operation::GetUserAvailability {
        return Err(Error::ServiceContract);
    }
    match coverage {
        Coverage::Existing => Ok(None),
        Coverage::Missing(gap) if gap.query == query => Ok(Some(gap)),
        Coverage::Missing(_) | Coverage::Unknown => Err(Error::ServiceContract),
    }
}

#[cfg(test)]
#[path = "classic_directory_calendar_tests.rs"]
mod tests;
