//! Read-only import plan for decoded RFC 5545 components in one authorized calendar.
//! Decode singleton properties strictly before planning. In particular, a malformed
//! RECURRENCE-ID must never become a master, and DTSTAMP must be present and UTC.
//! The caller authenticates organizers and rechecks the snapshot at commit.
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{btree_map::Entry, BTreeMap};

/// Limit each of the stored and incoming slices independently.
pub const MAX_COMPONENTS: usize = 5_000;
pub const MAX_UID_BYTES: usize = 1_024;
pub const MAX_ORGANIZER_BYTES: usize = 320;

// UTC Unix seconds for Gregorian years 0001 through 9999, inclusive.
const VALID_SECONDS: std::ops::RangeInclusive<i64> = -62_135_596_800..=253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RecurrenceId {
    /// Civil DATE encoded at UTC midnight, distinct from a timed midnight.
    Date(i64),
    /// Original instance in Unix seconds, resolved in the series time zone.
    DateTime(i64),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ComponentKey<'a> {
    pub calendar_id: i64,
    /// Decoded, case-sensitive TEXT. Never trim, truncate or fold case to match.
    pub uid: &'a str,
    /// None only for the master. A moved instance keeps its original ID.
    pub recurrence_id: Option<RecurrenceId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Component<'a> {
    pub key: ComponentKey<'a>,
    /// Canonical ASCII dot-atom ORGANIZER mailbox without mailto or SENT-BY.
    /// Compare byte-for-byte with the verified and stored identities.
    pub organizer: &'a str,
    /// Use zero for an absent SEQUENCE (RFC 5545 section 3.8.7.4).
    pub sequence: i32,
    /// Mandatory UTC DTSTAMP in Unix seconds.
    pub dtstamp: i64,
    /// Locally computed SHA-256 of the complete canonical component content,
    /// including cancellations. Never accept a digest asserted by the sender.
    pub content_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Incoming<'a> {
    pub component: Component<'a>,
    /// Independently verified organizer authority, including for new UIDs.
    /// For delegated sends this is the principal the sender may represent.
    pub verified_organizer: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportError {
    TooManyComponents,
    InvalidCalendar,
    CalendarMismatch,
    InvalidUid,
    InvalidRecurrenceId,
    InvalidOrganizer,
    OrganizerMismatch,
    InvalidSequence,
    InvalidDtstamp,
    DuplicateStoredKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Insert {
        incoming_index: usize,
    },
    Update {
        incoming_index: usize,
    },
    Duplicate,
    Stale,
    /// Different content at the same winning SEQUENCE and DTSTAMP. No write.
    Conflict,
}

fn valid_mailbox(value: &str) -> bool {
    if value.len() > MAX_ORGANIZER_BYTES {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && domain.len() <= 255
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl<'a> Component<'a> {
    // RFC 5546 section 2.1.5: a newer timestamp cannot rescue a lower sequence.
    fn revision(&self) -> (i32, i64) {
        (self.sequence, self.dtstamp)
    }

    fn validate(
        &self,
        calendar_id: i64,
        organizers: &mut BTreeMap<&'a str, &'a str>,
    ) -> Result<(), ImportError> {
        let key = self.key;
        if key.calendar_id != calendar_id {
            return Err(ImportError::CalendarMismatch);
        }
        if key.uid.len() > MAX_UID_BYTES
            || key.uid.trim().is_empty()
            || key.uid.chars().any(char::is_control)
        {
            return Err(ImportError::InvalidUid);
        }
        let valid_id = match key.recurrence_id {
            None => true,
            Some(RecurrenceId::Date(t)) => VALID_SECONDS.contains(&t) && t % 86_400 == 0,
            Some(RecurrenceId::DateTime(t)) => VALID_SECONDS.contains(&t),
        };
        if !valid_id {
            return Err(ImportError::InvalidRecurrenceId);
        }
        if self.sequence < 0 {
            return Err(ImportError::InvalidSequence);
        }
        if !VALID_SECONDS.contains(&self.dtstamp) {
            return Err(ImportError::InvalidDtstamp);
        }
        if !valid_mailbox(self.organizer) {
            return Err(ImportError::InvalidOrganizer);
        }
        // A new detached key must not bypass the existing series authority.
        if *organizers.entry(key.uid).or_insert(self.organizer) != self.organizer {
            return Err(ImportError::OrganizerMismatch);
        }
        Ok(())
    }
}

struct Winner<'a> {
    component: Component<'a>,
    index: usize,
    conflict: bool,
}

impl Winner<'_> {
    fn consider(&mut self, other: Self) {
        match other.component.revision().cmp(&self.component.revision()) {
            Ordering::Greater => *self = other,
            Ordering::Equal => {
                self.conflict |= other.component.content_digest != self.component.content_digest;
            }
            Ordering::Less => {}
        }
    }

    fn decision(&self, stored: Option<&Component<'_>>) -> Decision {
        let incoming_index = self.index;
        let revision = self.component.revision();
        match stored {
            Some(old) if old.revision() > revision => Decision::Stale,
            _ if self.conflict => Decision::Conflict,
            Some(old) if old.revision() == revision => {
                if old.content_digest == self.component.content_digest {
                    Decision::Duplicate
                } else {
                    Decision::Conflict
                }
            }
            Some(_) => Decision::Update { incoming_index },
            None => Decision::Insert { incoming_index },
        }
    }
}

/// Provide the complete stored snapshot for the affected UIDs, including masters,
/// exceptions and retained cancellations. Any invalid row or authority mismatch
/// rejects the entire batch, even for an obsolete revision.
///
/// Return one decision per incoming key. Only the greatest revision matters.
/// Identical copies share the first input index. A strictly newer revision
/// supersedes older conflicts regardless of arrival order.
pub fn plan_import<'a>(
    calendar_id: i64,
    stored: &[Component<'a>],
    incoming: &[Incoming<'a>],
) -> Result<BTreeMap<ComponentKey<'a>, Decision>, ImportError> {
    if calendar_id <= 0 {
        return Err(ImportError::InvalidCalendar);
    }
    if stored.len() > MAX_COMPONENTS || incoming.len() > MAX_COMPONENTS {
        return Err(ImportError::TooManyComponents);
    }

    let mut organizers = BTreeMap::new();
    let mut existing = BTreeMap::new();
    for row in stored {
        row.validate(calendar_id, &mut organizers)?;
        if existing.insert(row.key, row).is_some() {
            return Err(ImportError::DuplicateStoredKey);
        }
    }

    let mut winners = BTreeMap::new();
    for (index, item) in incoming.iter().enumerate() {
        let component = item.component;
        component.validate(calendar_id, &mut organizers)?;
        if component.organizer != item.verified_organizer {
            return Err(ImportError::OrganizerMismatch);
        }
        let candidate = Winner {
            component,
            index,
            conflict: false,
        };
        match winners.entry(component.key) {
            Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            Entry::Occupied(mut entry) => entry.get_mut().consider(candidate),
        }
    }

    Ok(winners
        .into_iter()
        .map(|(key, best)| (key, best.decision(existing.get(&key).copied())))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "owner@example.test";
    const OTHER: &str = "other@example.test";
    const MASTER: Component<'static> = Component {
        key: ComponentKey {
            calendar_id: 7,
            uid: "Series@example.test",
            recurrence_id: None,
        },
        organizer: OWNER,
        sequence: 2,
        dtstamp: 100,
        content_digest: [1; 32],
    };

    fn incoming(component: Component<'_>) -> Incoming<'_> {
        Incoming {
            component,
            verified_organizer: OWNER,
        }
    }

    fn detached(id: RecurrenceId) -> Component<'static> {
        let mut item = MASTER;
        item.key.recurrence_id = Some(id);
        item
    }

    #[test]
    fn exact_keys_keep_master_dates_times_and_opaque_uids_separate() {
        let mut lower = MASTER;
        lower.key.uid = "series@example.test";
        let mut spaced = MASTER;
        spaced.key.uid = "Series@example.test ";
        let midnight = detached(RecurrenceId::DateTime(0));
        let rows = [
            MASTER,
            detached(RecurrenceId::Date(0)),
            midnight,
            detached(RecurrenceId::DateTime(-1)),
            lower,
            spaced,
        ];
        let plan = plan_import(7, &[midnight], &rows.map(incoming)).unwrap();
        assert_eq!(plan.len(), rows.len());
        for (index, row) in rows.iter().enumerate() {
            let expected = if row == &midnight {
                Decision::Duplicate
            } else {
                Decision::Insert {
                    incoming_index: index,
                }
            };
            assert_eq!(plan[&row.key], expected);
        }
    }

    #[test]
    fn sequence_precedes_stamp_and_ties_require_equal_content() {
        let update = Decision::Update { incoming_index: 0 };
        for (sequence, dtstamp, digest, expected) in [
            (1, 101, 2, Decision::Stale),
            (2, 99, 2, Decision::Stale),
            (2, 100, 1, Decision::Duplicate),
            (2, 100, 2, Decision::Conflict),
            (2, 101, 2, update),
            (3, 99, 2, update),
            (i32::MAX, -1, 1, update),
        ] {
            let row = Component {
                sequence,
                dtstamp,
                content_digest: [digest; 32],
                ..MASTER
            };
            let plan = plan_import(7, &[MASTER], &[incoming(row)]).unwrap();
            assert_eq!(plan[&MASTER.key], expected, "{sequence} at {dtstamp}");
        }
    }

    #[test]
    fn batch_collapses_to_one_write_and_replay_is_a_noop() {
        let latest = Component {
            dtstamp: 101,
            content_digest: [2; 32],
            ..MASTER
        };
        let rows = [MASTER, latest, latest, MASTER].map(incoming);
        let create = plan_import(7, &[], &rows).unwrap();
        assert_eq!(create.len(), 1);
        assert_eq!(create[&MASTER.key], Decision::Insert { incoming_index: 1 });
        let update = plan_import(7, &[MASTER], &rows).unwrap();
        assert_eq!(update[&MASTER.key], Decision::Update { incoming_index: 1 });
        let replay = plan_import(7, &[latest], &rows).unwrap();
        assert_eq!(replay[&MASTER.key], Decision::Duplicate);
        assert!(plan_import(7, &[latest], &[]).unwrap().is_empty());
    }

    #[test]
    fn no_arrival_order_breaks_a_conflict_or_blocks_a_newer_revision() {
        let different = Component {
            content_digest: [2; 32],
            ..MASTER
        };
        let newer = Component {
            sequence: 3,
            dtstamp: 1,
            ..MASTER
        };
        for (a, b) in [(MASTER, different), (different, MASTER)] {
            let tied = [a, b, a].map(incoming);
            for stored in [&[][..], &[MASTER][..]] {
                let plan = plan_import(7, stored, &tied).unwrap();
                assert_eq!(plan[&MASTER.key], Decision::Conflict);
            }
            let stale = plan_import(7, &[newer], &tied).unwrap();
            assert_eq!(stale[&MASTER.key], Decision::Stale);
            for batch in [[newer, a, b], [a, newer, b], [a, b, newer]] {
                let plan = plan_import(7, &[MASTER], &batch.map(incoming)).unwrap();
                let Decision::Update { incoming_index } = plan[&MASTER.key] else {
                    panic!("expected a single update");
                };
                assert_eq!(batch[incoming_index], newer);
            }
        }
    }

    #[test]
    fn a_conflicting_exception_does_not_block_or_advance_its_master() {
        let exception = detached(RecurrenceId::DateTime(123));
        let revised = Component {
            sequence: 4,
            ..exception
        };
        let disputed = Component {
            content_digest: [2; 32],
            ..revised
        };
        let master_update = Component {
            sequence: 3,
            ..MASTER
        };
        let rows = [revised, master_update, disputed].map(incoming);
        let plan = plan_import(7, &[MASTER, exception], &rows).unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[&exception.key], Decision::Conflict);
        assert_eq!(plan[&MASTER.key], Decision::Update { incoming_index: 1 });
    }

    #[test]
    fn foreign_calendars_and_ambiguous_snapshots_abort_the_plan() {
        let mut foreign = MASTER;
        foreign.key.calendar_id = 8;
        assert_eq!(plan_import(0, &[], &[]), Err(ImportError::InvalidCalendar));
        assert_eq!(
            plan_import(7, &[foreign], &[incoming(MASTER)]),
            Err(ImportError::CalendarMismatch)
        );
        assert_eq!(
            plan_import(7, &[], &[incoming(MASTER), incoming(foreign)]),
            Err(ImportError::CalendarMismatch)
        );
        assert_eq!(
            plan_import(7, &[MASTER, MASTER], &[incoming(MASTER)]),
            Err(ImportError::DuplicateStoredKey)
        );
    }

    #[test]
    fn claimed_organizer_cannot_grant_authority_even_for_a_new_key() {
        let forged = Incoming {
            component: MASTER,
            verified_organizer: OTHER,
        };
        assert_eq!(
            plan_import(7, &[], &[forged]),
            Err(ImportError::OrganizerMismatch)
        );
        let newer = Component {
            sequence: 3,
            ..MASTER
        };
        assert_eq!(
            plan_import(7, &[MASTER], &[incoming(newer), forged]),
            Err(ImportError::OrganizerMismatch)
        );
    }

    #[test]
    fn authorized_other_organizer_cannot_take_over_any_part_of_a_series() {
        for mut component in [MASTER, detached(RecurrenceId::DateTime(123))] {
            component.organizer = OTHER;
            component.sequence = i32::MAX;
            let other = Incoming {
                component,
                verified_organizer: OTHER,
            };
            assert_eq!(
                plan_import(7, &[MASTER], &[other]),
                Err(ImportError::OrganizerMismatch)
            );
            assert_eq!(
                plan_import(7, &[], &[other, incoming(MASTER)]),
                Err(ImportError::OrganizerMismatch)
            );
            component.key.uid = "other-series";
            let independent = Incoming { component, ..other };
            assert!(plan_import(7, &[MASTER], &[independent]).is_ok());
        }
    }

    #[test]
    fn invalid_properties_are_never_coerced_into_valid_keys_or_revisions() {
        let reject = |row: Component<'_>, error| {
            assert_eq!(plan_import(7, &[], &[incoming(row)]), Err(error));
            assert_eq!(plan_import(7, &[row], &[]), Err(error));
        };
        for uid in ["", "  ", "a\nb", "a\0b", &"é".repeat(MAX_UID_BYTES / 2 + 1)] {
            let mut row = MASTER;
            row.key.uid = uid;
            reject(row, ImportError::InvalidUid);
        }
        for organizer in ["", "a@", "@b", "a@b@c", "a b@c", "a@b\r", "mailto:a@b"] {
            reject(
                Component {
                    organizer,
                    ..MASTER
                },
                ImportError::InvalidOrganizer,
            );
        }
        reject(
            Component {
                sequence: -1,
                ..MASTER
            },
            ImportError::InvalidSequence,
        );
        for t in [i64::MIN, i64::MAX] {
            reject(
                Component {
                    dtstamp: t,
                    ..MASTER
                },
                ImportError::InvalidDtstamp,
            );
            reject(
                detached(RecurrenceId::DateTime(t)),
                ImportError::InvalidRecurrenceId,
            );
        }
        reject(
            detached(RecurrenceId::Date(1)),
            ImportError::InvalidRecurrenceId,
        );
    }

    #[test]
    fn limits_apply_before_deduplication_and_allow_the_boundary() {
        let uid = "é".repeat(MAX_UID_BYTES / 2);
        let mut row = MASTER;
        row.key.uid = &uid;
        row.sequence = 0;
        let mut batch = vec![incoming(row); MAX_COMPONENTS];
        assert_eq!(plan_import(7, &[], &batch).unwrap().len(), 1);
        batch.push(incoming(row));
        assert_eq!(
            plan_import(7, &[], &batch),
            Err(ImportError::TooManyComponents)
        );
        assert_eq!(
            plan_import(7, &vec![row; MAX_COMPONENTS + 1], &[]),
            Err(ImportError::TooManyComponents)
        );
    }
}
