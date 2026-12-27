//! A15 synthetic replay for a single existing personal contact or timed event.
//! Restore only trusted snapshots. Resolve the live grant for every operation,
//! including retries. The caller owns enrollment rotation, durable tombstones,
//! verified group membership and decoding into the supported projection.
#![forbid(unsafe_code)]

use crate::ical_alarm_cap_guard::MAX_OFFSET_SECONDS;
use crate::reminder_planner::Schedule;
use crate::sync_token_guard::CollectionKind;
use jiff::SignedDuration;
use std::collections::BTreeSet;

pub const MAX_GROUPS: usize = 64;
const MAX_ZONE_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    WrongBinding,
    AccountRemoved,
    NotApproved,
    UnsupportedProtocol,
    ReadOnly,
    WrongItem,
    InvalidRevision,
    RevisionExhausted,
    WrongKind,
    InvalidGroups,
    InvalidSchedule,
    InvalidReminder,
    MissingDigest,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub mailbox_id: i64,
    pub collection_id: i64,
    pub kind: CollectionKind,
}

impl Scope {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.owner_id > 0 && self.mailbox_id > 0 && self.collection_id > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub device_id: i64,
    /// Rotate when the account is re-added, even on the same device.
    pub enrollment: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Removed,
    Denied,
    ReadOnly,
    ReadWrite,
}

/// Trusted evidence for this exact client and collection. Display/export
/// support alone provides no sync capability.
#[derive(Clone, Copy)]
pub struct LiveGrant {
    pub binding: Binding,
    pub access: Access,
    pub sync_protocol: Option<CollectionKind>,
}

pub struct Session {
    binding: Binding,
    removed: bool,
}

impl Session {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if !binding.scope.valid() || binding.device_id <= 0 || binding.enrollment <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            binding,
            removed: false,
        })
    }

    fn authorize(&mut self, grant: LiveGrant, scope: Scope, write: bool) -> Result<(), Denial> {
        if grant.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if self.removed || grant.access == Access::Removed {
            self.removed = true;
            return Err(Denial::AccountRemoved);
        }
        if grant.access == Access::Denied {
            return Err(Denial::NotApproved);
        }
        if scope != self.binding.scope {
            return Err(Denial::InvalidScope);
        }
        if grant.sync_protocol != Some(scope.kind) {
            return Err(Denial::UnsupportedProtocol);
        }
        if write && grant.access != Access::ReadWrite {
            return Err(Denial::ReadOnly);
        }
        Ok(())
    }
}

/// Stable IDs local to this address book. Bound input before deduplication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Groups(BTreeSet<i64>);

impl Groups {
    pub fn new(ids: &[i64]) -> Result<Self, Denial> {
        if ids.len() > MAX_GROUPS {
            return Err(Denial::InvalidGroups);
        }
        let mut groups = BTreeSet::new();
        for &id in ids {
            if id <= 0 || !groups.insert(id) {
                return Err(Denial::InvalidGroups);
            }
        }
        Ok(Self(groups))
    }

    pub fn ids(&self) -> &BTreeSet<i64> {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Fields {
    Contact {
        groups: Groups,
    },
    /// Original wall time in the series zone, independent of display zone.
    Event {
        schedule: Schedule,
        reminder_seconds_before: Option<i64>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Projection {
    /// Digest of the remaining normalized fields, excluding those below.
    pub other_fields: [u8; 32],
    pub fields: Fields,
}

impl Projection {
    fn validate(&self, kind: CollectionKind) -> Result<(), Denial> {
        if self.other_fields == [0; 32] {
            return Err(Denial::MissingDigest);
        }
        match (kind, &self.fields) {
            (CollectionKind::AddressBook, Fields::Contact { .. }) => {}
            (
                CollectionKind::Calendar,
                Fields::Event {
                    schedule,
                    reminder_seconds_before,
                },
            ) => {
                let zone = &schedule.zone;
                let name = zone.iana_name().ok_or(Denial::InvalidSchedule)?;
                if name.is_empty()
                    || name.len() > MAX_ZONE_BYTES
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b))
                    || name.split('/').any(str::is_empty)
                {
                    return Err(Denial::InvalidSchedule);
                }
                // Do not silently move a gap or choose a side of a fold.
                let first = zone
                    .to_ambiguous_timestamp(schedule.start)
                    .unambiguous()
                    .map_err(|_| Denial::InvalidSchedule)?;
                if let Some(seconds) = *reminder_seconds_before {
                    if !(0..=MAX_OFFSET_SECONDS).contains(&seconds) {
                        return Err(Denial::InvalidReminder);
                    }
                    first
                        .checked_sub(SignedDuration::from_secs(seconds))
                        .map_err(|_| Denial::InvalidReminder)?;
                }
            }
            _ => return Err(Denial::WrongKind),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Difference {
    OtherFields,
    ContactGroups,
    Start,
    Recurrence,
    Reminder,
    TimeZone,
}

#[must_use = "review every display and export difference separately"]
#[derive(Debug, Eq, PartialEq)]
pub struct Comparison {
    pub display: BTreeSet<Difference>,
    pub export: BTreeSet<Difference>,
}

impl Comparison {
    pub fn requires_review(&self) -> bool {
        !self.display.is_empty() || !self.export.is_empty()
    }
}

fn differences(
    expected: &Projection,
    observed: &Projection,
) -> Result<BTreeSet<Difference>, Denial> {
    let mut result = BTreeSet::new();
    if expected.other_fields != observed.other_fields {
        result.insert(Difference::OtherFields);
    }
    match (&expected.fields, &observed.fields) {
        (Fields::Contact { groups: a }, Fields::Contact { groups: b }) => {
            if a != b {
                result.insert(Difference::ContactGroups);
            }
        }
        (
            Fields::Event {
                schedule: a,
                reminder_seconds_before: alarm_a,
            },
            Fields::Event {
                schedule: b,
                reminder_seconds_before: alarm_b,
            },
        ) => {
            if a.start != b.start {
                result.insert(Difference::Start);
            }
            if a.recurrence != b.recurrence {
                result.insert(Difference::Recurrence);
            }
            if a.zone != b.zone {
                result.insert(Difference::TimeZone);
            }
            if alarm_a != alarm_b {
                result.insert(Difference::Reminder);
            }
        }
        _ => return Err(Denial::WrongKind),
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub scope: Scope,
    pub item_id: i64,
    pub revision: i64,
}

impl Version {
    fn validate(self) -> Result<(), Denial> {
        if !self.scope.valid() || self.item_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if self.revision <= 0 {
            return Err(Denial::InvalidRevision);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub source: Version,
    pub value: &'a Projection,
}

impl Observation<'_> {
    /// Local evidence only. A display-only host can compare already supplied
    /// samples without obtaining a session or reading the synchronized item.
    pub fn compare(
        self,
        display: Observation<'_>,
        export: Observation<'_>,
    ) -> Result<Comparison, Denial> {
        self.source.validate()?;
        if self.source != display.source || self.source != export.source {
            return Err(Denial::WrongItem);
        }
        let kind = self.source.scope.kind;
        self.value.validate(kind)?;
        display.value.validate(kind)?;
        export.value.validate(kind)?;
        Ok(Comparison {
            display: differences(self.value, display.value)?,
            export: differences(self.value, export.value)?,
        })
    }
}

#[must_use = "retain local changes for review and respect tombstones"]
#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    Applied(Version),
    Unchanged(Version),
    /// Keep the pending local edit or deletion for explicit resolution.
    Review(Version),
    Tombstone(Version),
}

pub struct Item {
    version: Version,
    value: Option<Projection>,
}

impl Item {
    /// None restores a terminal deletion for this identity.
    pub fn restore(version: Version, value: Option<Projection>) -> Result<Self, Denial> {
        version.validate()?;
        if let Some(projection) = &value {
            projection.validate(version.scope.kind)?;
        }
        Ok(Self { version, value })
    }

    pub fn read(
        &self,
        session: &mut Session,
        grant: LiveGrant,
    ) -> Result<(Version, Option<&Projection>), Denial> {
        session.authorize(grant, self.version.scope, false)?;
        Ok((self.version, self.value.as_ref()))
    }

    /// Both observations must come from the same synthetic item revision.
    /// Nonempty sets require review. No result certifies a live client.
    pub fn compare(
        &self,
        session: &mut Session,
        grant: LiveGrant,
        display: Observation<'_>,
        export: Observation<'_>,
    ) -> Result<Comparison, Denial> {
        let (source, value) = self.read(session, grant)?;
        Observation {
            source,
            value: value.ok_or(Denial::Deleted)?,
        }
        .compare(display, export)
    }

    /// Replay a complete offline replacement or deletion (None). The caller
    /// retains the proposal on conflict. No writes or notification side effects.
    pub fn replay(
        &mut self,
        session: &mut Session,
        grant: LiveGrant,
        base: Version,
        proposal: Option<&Projection>,
    ) -> Result<Outcome, Denial> {
        let current = self.version;
        session.authorize(grant, current.scope, true)?;
        if base.scope != current.scope || base.item_id != current.item_id {
            return Err(Denial::WrongItem);
        }
        if base.revision <= 0 || base.revision > current.revision {
            return Err(Denial::InvalidRevision);
        }
        if let Some(value) = proposal {
            value.validate(current.scope.kind)?;
        }
        if self.value.is_none() {
            return Ok(Outcome::Tombstone(current));
        }
        if self.value.as_ref() == proposal {
            return Ok(Outcome::Unchanged(current));
        }
        if base != current {
            return Ok(Outcome::Review(current));
        }
        let revision = current
            .revision
            .checked_add(1)
            .ok_or(Denial::RevisionExhausted)?;
        self.version = Version {
            revision,
            ..current
        };
        self.value = proposal.cloned();
        Ok(Outcome::Applied(self.version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reminder_planner::Recurrence;
    use jiff::{civil::date, tz::TimeZone};
    use CollectionKind::{AddressBook, Calendar};

    fn version(kind: CollectionKind) -> Version {
        Version {
            scope: Scope {
                tenant_id: 1,
                owner_id: 2,
                mailbox_id: 3,
                collection_id: 4,
                kind,
            },
            item_id: 5,
            revision: 7,
        }
    }

    fn device(scope: Scope, device_id: i64) -> Result<(Session, LiveGrant), Denial> {
        let binding = Binding {
            scope,
            device_id,
            enrollment: 1,
        };
        let grant = LiveGrant {
            binding,
            access: Access::ReadWrite,
            sync_protocol: Some(scope.kind),
        };
        Ok((Session::new(binding)?, grant))
    }

    fn contact(ids: &[i64]) -> Result<Projection, Denial> {
        Ok(Projection {
            other_fields: [1; 32],
            fields: Fields::Contact {
                groups: Groups::new(ids)?,
            },
        })
    }

    fn event(zone: TimeZone, recurrence: Recurrence, reminder: Option<i64>) -> Projection {
        Projection {
            other_fields: [2; 32],
            fields: Fields::Event {
                schedule: Schedule {
                    start: date(2026, 3, 1).at(9, 0, 0, 0),
                    zone,
                    recurrence,
                },
                reminder_seconds_before: reminder,
            },
        }
    }

    #[test]
    fn group_order_is_irrelevant_but_a_lost_export_group_is_reported() -> Result<(), Denial> {
        let source = version(AddressBook);
        let (mut session, grant) = device(source.scope, 10)?;
        let item = Item::restore(source, Some(contact(&[3, 9])?))?;
        let display = Observation {
            source,
            value: &contact(&[9, 3])?,
        };
        let export = Observation {
            source,
            value: &contact(&[9])?,
        };
        let report = item.compare(&mut session, grant, display, export)?;
        assert!(report.requires_review());
        assert!(report.display.is_empty());
        assert_eq!(report.export, BTreeSet::from([Difference::ContactGroups]));
        let foreign = Observation {
            source: Version {
                item_id: 6,
                ..source
            },
            ..export
        };
        assert_eq!(
            item.compare(&mut session, grant, display, foreign),
            Err(Denial::WrongItem)
        );
        Ok(())
    }

    #[test]
    fn recurrence_reminder_and_original_zone_are_independent_findings() -> Result<(), Denial> {
        let source = version(Calendar);
        let (mut session, grant) = device(source.scope, 10)?;
        let zone = TimeZone::get("America/New_York").map_err(|_| Denial::InvalidSchedule)?;
        let original = event(zone.clone(), Recurrence::Weekly, Some(900));
        let item = Item::restore(source, Some(original))?;
        let display = Observation {
            source,
            value: &event(zone, Recurrence::Once, None),
        };
        let export = Observation {
            source,
            value: &event(TimeZone::UTC, Recurrence::Weekly, Some(900)),
        };
        let report = item.compare(&mut session, grant, display, export)?;
        assert_eq!(
            report.display,
            BTreeSet::from([Difference::Recurrence, Difference::Reminder])
        );
        assert_eq!(report.export, BTreeSet::from([Difference::TimeZone]));
        Ok(())
    }

    #[test]
    fn concurrent_edits_and_stale_deletes_require_review() -> Result<(), Denial> {
        for (base, original, first, second) in [
            (
                version(AddressBook),
                contact(&[1])?,
                contact(&[2])?,
                contact(&[3])?,
            ),
            (
                version(Calendar),
                event(TimeZone::UTC, Recurrence::Once, None),
                event(TimeZone::UTC, Recurrence::Weekly, None),
                event(TimeZone::UTC, Recurrence::Once, Some(0)),
            ),
        ] {
            let mut item = Item::restore(base, Some(original))?;
            let (mut a, ga) = device(base.scope, 10)?;
            let (mut b, gb) = device(base.scope, 11)?;
            let next = Version {
                revision: 8,
                ..base
            };
            assert_eq!(
                item.replay(&mut a, ga, base, Some(&first))?,
                Outcome::Applied(next)
            );
            assert_eq!(
                item.replay(&mut a, ga, base, Some(&first))?,
                Outcome::Unchanged(next)
            );
            assert_eq!(
                item.replay(&mut b, gb, base, Some(&second))?,
                Outcome::Review(next)
            );
            assert_eq!(item.replay(&mut b, gb, base, None)?, Outcome::Review(next));
            assert_eq!(item.read(&mut b, gb)?, (next, Some(&first)));
            assert_eq!(
                item.replay(&mut b, gb, next, Some(&second))?,
                Outcome::Applied(Version {
                    revision: 9,
                    ..base
                })
            );
        }
        Ok(())
    }

    #[test]
    fn delete_fences_stale_and_current_edits_even_after_restore() -> Result<(), Denial> {
        for (base, value) in [
            (version(AddressBook), contact(&[7])?),
            (
                version(Calendar),
                event(TimeZone::UTC, Recurrence::Daily, Some(60)),
            ),
        ] {
            let mut item = Item::restore(base, Some(value.clone()))?;
            let (mut a, ga) = device(base.scope, 10)?;
            let (mut b, gb) = device(base.scope, 11)?;
            let deleted = Version {
                revision: 8,
                ..base
            };
            assert_eq!(
                item.replay(&mut a, ga, base, None)?,
                Outcome::Applied(deleted)
            );
            assert_eq!(
                item.replay(&mut b, gb, base, Some(&value))?,
                Outcome::Tombstone(deleted)
            );
            assert_eq!(item.read(&mut b, gb)?, (deleted, None));
            let mut restored = Item::restore(deleted, None)?;
            assert_eq!(
                restored.replay(&mut b, gb, deleted, Some(&value))?,
                Outcome::Tombstone(deleted)
            );
            assert_eq!(
                restored.replay(&mut a, ga, base, None)?,
                Outcome::Tombstone(deleted)
            );
            assert_eq!(restored.read(&mut a, ga)?, (deleted, None));
        }
        Ok(())
    }

    #[test]
    fn removal_is_terminal_for_old_enrollment() -> Result<(), Denial> {
        let base = version(AddressBook);
        let value = contact(&[7])?;
        let mut item = Item::restore(base, Some(value.clone()))?;
        let (mut old, grant) = device(base.scope, 10)?;
        let removed = LiveGrant {
            access: Access::Removed,
            ..grant
        };
        let fresh = LiveGrant {
            binding: Binding {
                enrollment: 2,
                ..grant.binding
            },
            ..grant
        };
        assert_eq!(item.read(&mut old, grant)?, (base, Some(&value)));
        assert_eq!(item.read(&mut old, fresh), Err(Denial::WrongBinding));
        assert_eq!(item.read(&mut old, removed), Err(Denial::AccountRemoved));
        assert_eq!(item.read(&mut old, grant), Err(Denial::AccountRemoved));
        let sample = Observation {
            source: base,
            value: &value,
        };
        assert_eq!(
            item.compare(&mut old, grant, sample, sample),
            Err(Denial::AccountRemoved)
        );
        assert_eq!(
            item.replay(&mut old, grant, base, None),
            Err(Denial::AccountRemoved)
        );
        let mut new = Session::new(fresh.binding)?;
        assert_eq!(item.read(&mut new, fresh)?, (base, Some(&value)));
        Ok(())
    }

    #[test]
    fn grant_must_match_device_scope_and_protocol_on_each_attempt() -> Result<(), Denial> {
        let base = version(Calendar);
        let value = event(TimeZone::UTC, Recurrence::Monthly, None);
        let mut item = Item::restore(base, Some(value.clone()))?;
        let (mut session, grant) = device(base.scope, 10)?;
        let (_, other) = device(base.scope, 11)?;
        let local = Observation {
            source: base,
            value: &value,
        };
        assert!(!local.compare(local, local)?.requires_review());
        let foreign = LiveGrant {
            access: Access::Removed,
            ..other
        };
        assert_eq!(item.read(&mut session, foreign), Err(Denial::WrongBinding));
        for sync_protocol in [None, Some(AddressBook)] {
            let unsupported = LiveGrant {
                sync_protocol,
                ..grant
            };
            assert_eq!(
                item.read(&mut session, unsupported),
                Err(Denial::UnsupportedProtocol)
            );
            assert_eq!(
                item.replay(&mut session, unsupported, base, None),
                Err(Denial::UnsupportedProtocol)
            );
        }
        let denied = LiveGrant {
            access: Access::Denied,
            ..grant
        };
        assert_eq!(item.read(&mut session, denied), Err(Denial::NotApproved));
        let reader = LiveGrant {
            access: Access::ReadOnly,
            ..grant
        };
        assert_eq!(
            item.replay(&mut session, reader, base, None),
            Err(Denial::ReadOnly)
        );
        assert_eq!(item.read(&mut session, reader)?, (base, Some(&value)));
        Ok(())
    }

    #[test]
    fn scope_and_version_mismatches_leave_state_intact() -> Result<(), Denial> {
        let base = version(AddressBook);
        let scope = base.scope;
        let value = contact(&[])?;
        let mut item = Item::restore(base, Some(value.clone()))?;
        let (mut session, grant) = device(scope, 10)?;
        for wrong in [
            Scope {
                tenant_id: 9,
                ..scope
            },
            Scope {
                owner_id: 9,
                ..scope
            },
            Scope {
                mailbox_id: 9,
                ..scope
            },
            Scope {
                collection_id: 9,
                ..scope
            },
            Scope {
                kind: Calendar,
                ..scope
            },
        ] {
            let (mut foreign, other) = device(wrong, 10)?;
            assert_eq!(item.read(&mut foreign, other), Err(Denial::InvalidScope));
            let attempted = Version {
                scope: wrong,
                ..base
            };
            assert_eq!(
                item.replay(&mut session, grant, attempted, None),
                Err(Denial::WrongItem)
            );
        }
        for revision in [0, 8] {
            let invalid = Version { revision, ..base };
            assert_eq!(
                item.replay(&mut session, grant, invalid, None),
                Err(Denial::InvalidRevision)
            );
        }
        assert_eq!(item.read(&mut session, grant)?, (base, Some(&value)));
        Ok(())
    }

    #[test]
    fn reject_ambiguous_or_nonexistent_series_start() -> Result<(), Denial> {
        let source = version(Calendar);
        let zone = TimeZone::get("America/New_York").map_err(|_| Denial::InvalidSchedule)?;
        for start in [
            date(2026, 3, 8).at(2, 30, 0, 0),
            date(2026, 11, 1).at(1, 30, 0, 0),
        ] {
            let mut value = event(zone.clone(), Recurrence::Weekly, None);
            let Fields::Event { schedule, .. } = &mut value.fields else {
                return Err(Denial::WrongKind);
            };
            schedule.start = start;
            assert!(matches!(
                Item::restore(source, Some(value)),
                Err(Denial::InvalidSchedule)
            ));
        }
        Ok(())
    }

    #[test]
    fn invalid_inputs_and_exhaustion_do_not_publish_an_edit() -> Result<(), Denial> {
        assert_eq!(Groups::new(&[1, 1]), Err(Denial::InvalidGroups));
        assert_eq!(Groups::new(&[0]), Err(Denial::InvalidGroups));
        let ids: Vec<i64> = (1..=64).collect();
        assert_eq!(Groups::new(&ids)?.ids().len(), MAX_GROUPS);
        let excess: Vec<i64> = (1..=65).collect();
        assert_eq!(Groups::new(&excess), Err(Denial::InvalidGroups));
        let base = Version {
            revision: i64::MAX,
            ..version(Calendar)
        };
        let (mut session, grant) = device(base.scope, 10)?;
        let original = event(TimeZone::UTC, Recurrence::Daily, Some(MAX_OFFSET_SECONDS));
        let mut item = Item::restore(base, Some(original.clone()))?;
        for seconds in [-1, MAX_OFFSET_SECONDS + 1] {
            let bad = event(TimeZone::UTC, Recurrence::Daily, Some(seconds));
            assert_eq!(
                item.replay(&mut session, grant, base, Some(&bad)),
                Err(Denial::InvalidReminder)
            );
        }
        let unknown = event(TimeZone::unknown(), Recurrence::Daily, None);
        assert_eq!(
            item.replay(&mut session, grant, base, Some(&unknown)),
            Err(Denial::InvalidSchedule)
        );
        assert_eq!(
            item.replay(&mut session, grant, base, Some(&contact(&[])?)),
            Err(Denial::WrongKind)
        );
        assert_eq!(
            item.replay(&mut session, grant, base, None),
            Err(Denial::RevisionExhausted)
        );
        assert_eq!(item.read(&mut session, grant)?, (base, Some(&original)));
        Ok(())
    }
}
