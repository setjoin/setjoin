//! J03 (#1012) offline verification of the frozen rolling audit.
//! The host supplies the audit window and verified provenance independently
//! of the submitted candidates. No disposition grants approval or adds scope.
#![forbid(unsafe_code)]

use setjoin_contracts::rfc3339::parse_strict;
use std::collections::{BTreeMap, BTreeSet};

pub const ROSTER_SIZE: usize = 68;
const MAX_ID_BYTES: usize = 128;
const MAX_REFERENCE_BYTES: usize = 512;

#[derive(Clone, Copy)]
pub struct AuditWindow<'a> {
    pub tenant_id: i64,
    pub final_round: u32,
    pub as_of: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SourceClass {
    TenantAnnouncement,
    OfficialPublicDoc,
    Preview,
    Retired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Change<'a> {
    pub product: &'a str,
    pub scope: &'a str,
    pub change_id: &'a str,
    pub from_version: &'a str,
    pub to_version: &'a str,
}

/// One host-verified record per frozen slot. A reference identifies a
/// particular notice or document section. Dates are UTC calendar days.
#[derive(Clone, Copy)]
pub struct Provenance<'a> {
    pub recorded: Candidate<'a>,
    pub round: u32,
    pub applicable: bool,
    pub published_on: &'a str,
    pub verified_on: &'a str,
}

#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub tenant_id: i64,
    pub slot: usize,
    pub change: Change<'a>,
    pub source_ref: &'a str,
    pub class: SourceClass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Excluded,
    ObservationOnly,
    LeadForOwnerReview,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidTenant,
    InvalidWindow,
    WrongCount,
    InvalidSlot,
    DuplicateSlot,
    InvalidRound,
    InvalidProvenance,
    ConflictingSource,
    InvalidChange,
    InvalidVersionDelta,
    ChangeMismatch,
    DuplicateChange,
}

fn valid_day(day: &str) -> bool {
    day.len() == 10 && parse_strict(&format!("{day}T00:00:00Z")).is_some_and(|parts| parts.year > 0)
}

fn valid_id(value: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&value.len())
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn check_slot(window: AuditWindow<'_>, tenant_id: i64, slot: usize) -> Result<(), Denial> {
    if tenant_id != window.tenant_id {
        return Err(Denial::InvalidTenant);
    }
    if !(1..=ROSTER_SIZE).contains(&slot) {
        return Err(Denial::InvalidSlot);
    }
    Ok(())
}

impl Provenance<'_> {
    fn validate(&self, window: AuditWindow<'_>) -> Result<(), Denial> {
        let recorded = self.recorded;
        check_slot(window, recorded.tenant_id, recorded.slot)?;
        if !(1..=window.final_round).contains(&self.round) {
            return Err(Denial::InvalidRound);
        }
        let change = recorded.change;
        if !valid_id(change.product) || !valid_id(change.scope) || !valid_id(change.change_id) {
            return Err(Denial::InvalidChange);
        }
        if !valid_id(change.from_version)
            || !valid_id(change.to_version)
            || change.from_version == change.to_version
        {
            return Err(Denial::InvalidVersionDelta);
        }
        if !(1..=MAX_REFERENCE_BYTES).contains(&recorded.source_ref.len())
            || !recorded.source_ref.bytes().all(|b| b.is_ascii_graphic())
            || !recorded
                .source_ref
                .bytes()
                .any(|b| b.is_ascii_alphanumeric())
            || !valid_day(self.published_on)
            || !valid_day(self.verified_on)
            || self.published_on > self.verified_on
            || self.verified_on > window.as_of
        {
            return Err(Denial::InvalidProvenance);
        }
        Ok(())
    }

    fn disposition(&self, observation_start: u32) -> Disposition {
        if !self.applicable {
            return Disposition::Excluded;
        }
        match self.recorded.class {
            SourceClass::Preview | SourceClass::Retired => Disposition::Excluded,
            SourceClass::TenantAnnouncement => Disposition::ObservationOnly,
            SourceClass::OfficialPublicDoc if self.round >= observation_start => {
                Disposition::ObservationOnly
            }
            SourceClass::OfficialPublicDoc => Disposition::LeadForOwnerReview,
        }
    }
}

/// Verify both complete sets in any order. Return only per-slot review
/// limits, withholding the entire result on any invalid or ambiguous row.
pub fn verify_roster(
    window: AuditWindow<'_>,
    provenance: &[Provenance<'_>],
    candidates: &[Candidate<'_>],
) -> Result<BTreeMap<usize, Disposition>, Denial> {
    if window.tenant_id <= 0 {
        return Err(Denial::InvalidTenant);
    }
    if window.final_round < 2 || !valid_day(window.as_of) {
        return Err(Denial::InvalidWindow);
    }
    let observation_start = window
        .final_round
        .checked_sub(1)
        .ok_or(Denial::InvalidWindow)?;
    if candidates.len() != ROSTER_SIZE || provenance.len() != ROSTER_SIZE {
        return Err(Denial::WrongCount);
    }

    let mut by_slot = BTreeMap::new();
    let mut classes = BTreeMap::new();
    for source in provenance {
        source.validate(window)?;
        let recorded = source.recorded;
        if by_slot.insert(recorded.slot, source).is_some() {
            return Err(Denial::DuplicateSlot);
        }
        if classes
            .insert(recorded.source_ref, recorded.class)
            .is_some_and(|prior| prior != recorded.class)
        {
            return Err(Denial::ConflictingSource);
        }
    }

    let mut results = BTreeMap::new();
    let mut changes = BTreeSet::new();
    for row in candidates {
        check_slot(window, row.tenant_id, row.slot)?;
        // Every slot exists exactly once in the validated provenance set.
        let source = by_slot.remove(&row.slot).ok_or(Denial::DuplicateSlot)?;
        if row.source_ref != source.recorded.source_ref || row.class != source.recorded.class {
            return Err(Denial::ConflictingSource);
        }
        let change = source.recorded.change;
        if row.change != change {
            return Err(Denial::ChangeMismatch);
        }
        // Re-citing a change in a later round or from another document
        // in the same channel does not make it a distinct change.
        if !changes.insert((
            row.class,
            change.product.to_ascii_lowercase(),
            change.scope.to_ascii_lowercase(),
            change.change_id.to_ascii_lowercase(),
            change.from_version,
            change.to_version,
        )) {
            return Err(Denial::DuplicateChange);
        }
        results.insert(row.slot, source.disposition(observation_start));
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::{Excluded, LeadForOwnerReview, ObservationOnly};
    use SourceClass::{OfficialPublicDoc, Preview, Retired, TenantAnnouncement};

    const WINDOW: AuditWindow<'static> = AuditWindow {
        tenant_id: 17,
        final_round: 6,
        as_of: "2024-06-15",
    };

    // Keep the fixture size independent of the production constant.
    type Labels = [(usize, String, String); 68];

    fn labels() -> Labels {
        std::array::from_fn(|index| {
            let slot = index.saturating_add(1);
            (
                slot,
                format!("change-{slot}"),
                format!("fixture:release-{slot}"),
            )
        })
    }

    fn records(labels: &Labels) -> [Provenance<'_>; 68] {
        labels.each_ref().map(|(slot, id, reference)| Provenance {
            recorded: Candidate {
                tenant_id: WINDOW.tenant_id,
                slot: *slot,
                change: Change {
                    product: "Mail",
                    scope: "Desktop",
                    change_id: id,
                    from_version: "1.0",
                    to_version: "1.1",
                },
                source_ref: reference,
                class: OfficialPublicDoc,
            },
            round: 4,
            applicable: true,
            published_on: "2024-02-29",
            verified_on: "2024-06-10",
        })
    }

    fn check(sources: &[Provenance<'_>; 68]) -> Result<BTreeMap<usize, Disposition>, Denial> {
        verify_roster(WINDOW, sources, &sources.each_ref().map(|s| s.recorded))
    }

    #[test]
    fn exact_frozen_slots_in_any_order() -> Result<(), Denial> {
        let ids = labels();
        let sources = records(&ids);
        let mut rows = sources.iter().map(|s| s.recorded).collect::<Vec<_>>();
        rows.reverse();
        let result = verify_roster(WINDOW, &sources, &rows)?;
        assert!(result.keys().copied().eq(1..=68));
        assert!(result.values().all(|value| *value == LeadForOwnerReview));

        let [first, ..] = sources;
        rows.push(first.recorded);
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::WrongCount)
        );
        rows.truncate(67);
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::WrongCount)
        );
        for (slot, error) in [
            (0, Denial::InvalidSlot),
            (69, Denial::InvalidSlot),
            (2, Denial::DuplicateSlot),
        ] {
            rows.push(Candidate {
                slot,
                ..first.recorded
            });
            assert_eq!(verify_roster(WINDOW, &sources, &rows), Err(error));
            rows.truncate(67);
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_or_repeated_provenance_and_foreign_tenants() {
        let ids = labels();
        let mut sources = records(&ids);
        let mut rows = sources.map(|s| s.recorded);
        let [_, rest @ ..] = &sources;
        assert_eq!(verify_roster(WINDOW, rest, &rows), Err(Denial::WrongCount));
        let invalid = AuditWindow {
            tenant_id: 0,
            ..WINDOW
        };
        assert_eq!(
            verify_roster(invalid, &sources, &rows),
            Err(Denial::InvalidTenant)
        );
        let [row, ..] = &mut rows;
        row.tenant_id = 18;
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::InvalidTenant)
        );
        let [source, ..] = &mut sources;
        source.recorded.tenant_id = 18;
        assert_eq!(check(&sources), Err(Denial::InvalidTenant));
        let [source, ..] = &mut sources;
        source.recorded.tenant_id = WINDOW.tenant_id;
        source.recorded.slot = 2;
        assert_eq!(check(&sources), Err(Denial::DuplicateSlot));
    }

    #[test]
    fn rejects_relabelled_sources_and_swapped_references() {
        let ids = labels();
        for class in [TenantAnnouncement, Preview, Retired] {
            let mut sources = records(&ids);
            let rows = sources.map(|s| s.recorded);
            let [first, ..] = &mut sources;
            first.recorded.class = class;
            assert_eq!(
                verify_roster(WINDOW, &sources, &rows),
                Err(Denial::ConflictingSource)
            );
            let [first, second, ..] = &mut sources;
            second.recorded.source_ref = first.recorded.source_ref;
            assert_eq!(check(&sources), Err(Denial::ConflictingSource));
        }
        let sources = records(&ids);
        let mut rows = sources.map(|s| s.recorded);
        let [first, second, ..] = &mut rows;
        first.source_ref = second.source_ref;
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::ConflictingSource)
        );
    }

    #[test]
    fn independent_channels_do_not_promote_each_other() -> Result<(), Denial> {
        let ids = labels();
        let mut sources = records(&ids);
        let [public, notice, preview, retired, unrelated, ..] = &mut sources;
        notice.recorded.class = TenantAnnouncement;
        preview.recorded.class = Preview;
        retired.recorded.class = Retired;
        for source in [notice, preview, retired] {
            source.recorded.change = public.recorded.change;
        }
        unrelated.applicable = false;
        let result = check(&sources)?;
        assert_eq!(result.get(&1), Some(&LeadForOwnerReview));
        assert_eq!(result.get(&2), Some(&ObservationOnly));
        for slot in 3..=5 {
            assert_eq!(result.get(&slot), Some(&Excluded));
        }
        Ok(())
    }

    #[test]
    fn last_two_rounds_are_observations_even_for_public_docs() -> Result<(), Denial> {
        let ids = labels();
        let mut sources = records(&ids);
        let [_, previous, last, ..] = &mut sources;
        previous.round = 5;
        last.round = 6;
        let result = check(&sources)?;
        assert_eq!(result.get(&1), Some(&LeadForOwnerReview));
        assert_eq!(result.get(&2), Some(&ObservationOnly));
        assert_eq!(result.get(&3), Some(&ObservationOnly));

        let rows = sources.map(|s| s.recorded);
        for source in &mut sources {
            source.round = 1;
        }
        let window = AuditWindow {
            final_round: 2,
            ..WINDOW
        };
        assert!(verify_roster(window, &sources, &rows)?
            .values()
            .all(|d| *d == ObservationOnly));
        for invalid in [
            AuditWindow {
                final_round: 1,
                ..WINDOW
            },
            AuditWindow {
                as_of: "2024-06-31",
                ..WINDOW
            },
        ] {
            assert_eq!(
                verify_roster(invalid, &sources, &rows),
                Err(Denial::InvalidWindow)
            );
        }
        for round in [0, 7] {
            let [first, ..] = &mut sources;
            first.round = round;
            assert_eq!(check(&sources), Err(Denial::InvalidRound));
        }
        Ok(())
    }

    #[test]
    fn incomplete_or_impossible_provenance_fails_even_for_exclusions() {
        let ids = labels();
        let long = "x".repeat(513);
        for (reference, published, verified) in [
            ("", "2024-06-01", "2024-06-10"),
            ("---", "2024-06-01", "2024-06-10"),
            ("bad ref", "2024-06-01", "2024-06-10"),
            (long.as_str(), "2024-06-01", "2024-06-10"),
            ("ref", "", "2024-06-10"),
            ("ref", "2024-06-01", ""),
            ("ref", "2023-02-29", "2024-06-10"),
            ("ref", "2024-06-11", "2024-06-10"),
            ("ref", "2024-06-01", "2024-06-16"),
        ] {
            let mut sources = records(&ids);
            let [first, ..] = &mut sources;
            first.recorded.class = Retired;
            first.recorded.source_ref = reference;
            first.published_on = published;
            first.verified_on = verified;
            assert_eq!(check(&sources), Err(Denial::InvalidProvenance));
        }
    }

    #[test]
    fn change_must_be_complete_and_match_the_recorded_delta() {
        let ids = labels();
        let long = "x".repeat(129);
        let mut sources = records(&ids);
        let [first, ..] = sources;
        let valid = first.recorded.change;
        for change in [
            Change {
                product: "",
                ..valid
            },
            Change {
                scope: " ",
                ..valid
            },
            Change {
                change_id: &long,
                ..valid
            },
        ] {
            let [source, ..] = &mut sources;
            source.recorded.change = change;
            assert_eq!(check(&sources), Err(Denial::InvalidChange));
        }
        for change in [
            Change {
                from_version: "",
                ..valid
            },
            Change {
                to_version: "",
                ..valid
            },
            Change {
                to_version: "1.0",
                ..valid
            },
        ] {
            let [source, ..] = &mut sources;
            source.recorded.change = change;
            assert_eq!(check(&sources), Err(Denial::InvalidVersionDelta));
        }
        let sources = records(&ids);
        let mut rows = sources.map(|s| s.recorded);
        let [row, ..] = &mut rows;
        row.change.to_version = "2.0";
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::ChangeMismatch)
        );
    }

    #[test]
    fn changing_slot_round_case_or_citation_does_not_hide_a_duplicate() {
        let ids = labels();
        let mut sources = records(&ids);
        let [_, second, ..] = &mut sources;
        second.round = 6;
        second.recorded.change.product = "MAIL";
        second.recorded.change.change_id = "CHANGE-1";
        assert_eq!(check(&sources), Err(Denial::DuplicateChange));
        let [_, second, ..] = &mut sources;
        second.recorded.change.to_version = "1.2";
        assert!(check(&sources).is_ok());
    }
}
