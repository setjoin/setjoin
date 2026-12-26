//! Parsed custom VTIMEZONE tables for one fixed, half-open UTC window.
//! Supply the authenticated tenant and its authorized definition on every
//! lookup. A TZID alone never selects a table, even within one tenant.
#![forbid(unsafe_code)]

use crate::ical_wire::valid_tzid_syntax;
use crate::recurrence_dst::MAX_WINDOW_DAYS;
use crate::vtimezone_validator::{validate_vtimezone, Transition, ZoneError};
use jiff::{tz::Offset, SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};
use std::ops::Range;

pub const MAX_CACHED_ZONES: usize = 256;
pub const MAX_TOTAL_TRANSITIONS: usize = 65_536;
// Apply the validator's wire bounds even on a cache hit.
const MAX_COMPONENT_BYTES: usize = 64 * 1024;
const MAX_TZID_BYTES: usize = 255;
// Match vtimezone_validator::padded_window for local gaps and folds.
const MARGIN: SignedDuration = SignedDuration::from_hours(36);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheError {
    InvalidLimits,
    InvalidTenant,
    DuplicateTzid,
    Zone(ZoneError),
    TransitionLimit,
    InconsistentCache,
}

fn check_tzid(tzid: &str) -> Result<(), CacheError> {
    if tzid.len() > MAX_TZID_BYTES
        || !valid_tzid_syntax(tzid)
        || tzid.split('/').any(|part| matches!(part, "" | "." | ".."))
        || tzid.eq_ignore_ascii_case("Etc/Unknown")
    {
        return Err(CacheError::Zone(ZoneError::InvalidTzid));
    }
    Ok(())
}

/// Preflight the decoded IDs of one VCALENDAR before looking up its components.
/// Two definitions in the same input are ambiguous even if their bytes match.
pub fn validate_unique_tzids(tzids: &[&str]) -> Result<(), CacheError> {
    if tzids.len() > MAX_CACHED_ZONES {
        return Err(CacheError::Zone(ZoneError::InputLimit));
    }
    let mut seen = BTreeSet::new();
    for &tzid in tzids {
        check_tzid(tzid)?;
        if !seen.insert(tzid) {
            return Err(CacheError::DuplicateTzid);
        }
    }
    Ok(())
}

// Hash the same logical lines as validate_vtimezone, each terminated by CRLF.
// Preserve value bytes, case and order. Invalid framing must never alias a hit.
fn canonical_digest(raw: &str) -> Result<[u8; 32], CacheError> {
    if raw.len() > MAX_COMPONENT_BYTES {
        return Err(CacheError::Zone(ZoneError::InputLimit));
    }
    if raw.is_empty() || raw.starts_with([' ', '\t']) {
        return Err(CacheError::Zone(ZoneError::InvalidComponent));
    }
    let mut hash = Sha256::new();
    for (index, line) in raw.lines().enumerate() {
        let continuation = line.strip_prefix([' ', '\t']);
        let content = continuation.unwrap_or(line);
        if line.is_empty()
            || content.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
        {
            return Err(CacheError::Zone(ZoneError::InvalidComponent));
        }
        if continuation.is_none() && index != 0 {
            hash.update(b"\r\n");
        }
        hash.update(content);
    }
    hash.update(b"\r\n");
    Ok(hash.finalize().into())
}

/// Compact UTC lookup table. The validator also keeps private padding for
/// local gap/fold resolution. Copy only visible transitions so every retained
/// row is charged, and carry the offset from earlier history separately.
#[derive(Debug)]
pub struct ParsedZone {
    window: Range<Timestamp>,
    initial: Offset,
    transitions: Box<[Transition]>,
}

impl ParsedZone {
    fn parse(
        tzid: &str,
        raw: &str,
        window: Range<Timestamp>,
        max_transitions: usize,
    ) -> Result<Self, CacheError> {
        let parsed = validate_vtimezone(raw, window.clone()).map_err(CacheError::Zone)?;
        if parsed.tzid() != tzid {
            return Err(CacheError::Zone(ZoneError::TzidMismatch));
        }
        let visible = parsed.transitions();
        if visible.len() > max_transitions {
            return Err(CacheError::TransitionLimit);
        }
        let mut transitions = Vec::new();
        transitions
            .try_reserve_exact(visible.len())
            .map_err(|_| CacheError::TransitionLimit)?;
        transitions.extend_from_slice(visible);
        Ok(Self {
            initial: parsed.offset_at(window.start).map_err(CacheError::Zone)?,
            transitions: transitions.into_boxed_slice(),
            window,
        })
    }

    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }

    pub fn offset_at(&self, at: Timestamp) -> Result<Offset, ZoneError> {
        if !self.window.contains(&at) {
            return Err(ZoneError::OutOfRange);
        }
        let end = self.transitions.partition_point(|change| change.at <= at);
        Ok(end
            .checked_sub(1)
            .and_then(|index| self.transitions.get(index))
            .map_or(self.initial, |change| change.to))
    }
}

struct Entry {
    tenant_id: i64,
    tzid: Box<str>,
    canonical_digest: [u8; 32],
    zone: ParsedZone,
}

pub struct TzCache {
    window: Range<Timestamp>,
    max_zones: usize,
    max_transitions: usize,
    total_transitions: usize,
    // Oldest first. The small hard cap bounds both search and promotion.
    entries: VecDeque<Entry>,
}

impl TzCache {
    pub fn new(
        window: Range<Timestamp>,
        max_zones: usize,
        max_transitions: usize,
    ) -> Result<Self, CacheError> {
        if !(1..=MAX_CACHED_ZONES).contains(&max_zones)
            || !(1..=MAX_TOTAL_TRANSITIONS).contains(&max_transitions)
        {
            return Err(CacheError::InvalidLimits);
        }
        if window.is_empty()
            || window.end.duration_since(window.start)
                > SignedDuration::from_hours(MAX_WINDOW_DAYS * 24)
        {
            return Err(CacheError::Zone(ZoneError::InvalidWindow));
        }
        if window.start.checked_sub(MARGIN).is_err() || window.end.checked_add(MARGIN).is_err() {
            return Err(CacheError::Zone(ZoneError::OutOfRange));
        }
        let mut entries = VecDeque::new();
        entries
            .try_reserve_exact(max_zones)
            .map_err(|_| CacheError::InvalidLimits)?;
        Ok(Self {
            window,
            max_zones,
            max_transitions,
            total_transitions: 0,
            entries,
        })
    }

    pub fn zone_count(&self) -> usize {
        self.entries.len()
    }

    pub fn total_transitions(&self) -> usize {
        self.total_transitions
    }

    /// Only an exact (tenant, TZID, digest) hit refreshes recency. A new
    /// revision supersedes the previous one only after complete validation.
    pub fn get_or_parse(
        &mut self,
        tenant_id: i64,
        tzid: &str,
        raw: &str,
    ) -> Result<&ParsedZone, CacheError> {
        if tenant_id <= 0 {
            return Err(CacheError::InvalidTenant);
        }
        check_tzid(tzid)?;
        let digest = canonical_digest(raw)?;
        let same_id = |e: &Entry| e.tenant_id == tenant_id && e.tzid.as_ref() == tzid;
        if let Some(index) = self
            .entries
            .iter()
            .position(|e| same_id(e) && e.canonical_digest == digest)
        {
            let hit = self
                .entries
                .remove(index)
                .ok_or(CacheError::InconsistentCache)?;
            self.entries.push_back(hit);
        } else {
            let zone = ParsedZone::parse(tzid, raw, self.window.clone(), self.max_transitions)?;
            let previous = self.entries.iter().position(same_id);
            self.insert(
                Entry {
                    tenant_id,
                    tzid: tzid.into(),
                    canonical_digest: digest,
                    zone,
                },
                previous,
            )?;
        }
        self.entries
            .back()
            .map(|e| &e.zone)
            .ok_or(CacheError::InconsistentCache)
    }

    fn insert(&mut self, entry: Entry, previous: Option<usize>) -> Result<(), CacheError> {
        let mut total = self
            .total_transitions
            .checked_add(entry.zone.transitions.len())
            .ok_or(CacheError::TransitionLimit)?;
        if let Some(index) = previous {
            let old = self
                .entries
                .remove(index)
                .ok_or(CacheError::InconsistentCache)?;
            total = total
                .checked_sub(old.zone.transitions.len())
                .ok_or(CacheError::InconsistentCache)?;
        }
        while self.entries.len() >= self.max_zones || total > self.max_transitions {
            let old = self
                .entries
                .pop_front()
                .ok_or(CacheError::InconsistentCache)?;
            total = total
                .checked_sub(old.zone.transitions.len())
                .ok_or(CacheError::InconsistentCache)?;
        }
        self.entries.push_back(entry);
        self.total_transitions = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = "BEGIN:VTIMEZONE\nTZID:Custom/East\n\
        BEGIN:STANDARD\nDTSTART:20260601T000000\n\
        TZOFFSETFROM:+0000\nTZOFFSETTO:+0100\nEND:STANDARD\nEND:VTIMEZONE\n";

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn window() -> Range<Timestamp> {
        ts("2026-01-01T00:00Z")..ts("2027-01-01T00:00Z")
    }

    fn recurring() -> String {
        ZONE.replace("+0100", "+0000").replace(
            "END:STANDARD",
            "RDATE:20260701T000000,20260801T000000\nEND:STANDARD",
        )
    }

    fn tenants(cache: &TzCache) -> Vec<i64> {
        cache.entries.iter().map(|e| e.tenant_id).collect()
    }

    #[test]
    fn tenant_and_revision_are_both_required() {
        let mut cache = TzCache::new(window(), 4, 4).unwrap();
        let at = ts("2026-06-01T00:00Z");
        let revised = ZONE.replace("+0100", "-0200");
        for (tenant, raw, seconds) in [
            (1, ZONE, 3600),
            (2, ZONE, 3600),
            (1, revised.as_str(), -7200),
            (2, ZONE, 3600),
        ] {
            let zone = cache.get_or_parse(tenant, "Custom/East", raw).unwrap();
            assert_eq!(zone.offset_at(at).unwrap().seconds(), seconds);
        }
        assert_eq!(tenants(&cache), [1, 2]);
        assert_eq!(cache.total_transitions(), 2);
        assert_eq!(
            cache.get_or_parse(2, "Custom/east", ZONE).unwrap_err(),
            CacheError::Zone(ZoneError::TzidMismatch)
        );
        let other = ZONE.replace("Custom/East", "Custom/east");
        cache.get_or_parse(2, "Custom/east", &other).unwrap();
        assert_eq!(cache.zone_count(), 3);
    }

    #[test]
    fn unfolded_hit_promotes_only_the_matching_tenant() {
        let mut cache = TzCache::new(window(), 2, 8).unwrap();
        let folded = ZONE.replace("East", "Ea\n\tst").replace('\n', "\r\n");
        let expected: [u8; 32] = Sha256::digest(ZONE.replace('\n', "\r\n")).into();
        assert_eq!(canonical_digest(&folded), Ok(expected));
        let original = cache
            .get_or_parse(1, "Custom/East", ZONE)
            .unwrap()
            .transitions()
            .as_ptr();
        cache.get_or_parse(2, "Custom/East", ZONE).unwrap();
        let hit = cache.get_or_parse(1, "Custom/East", &folded).unwrap();
        assert_eq!(hit.transitions().as_ptr(), original);
        cache.get_or_parse(3, "Custom/East", ZONE).unwrap();
        assert_eq!(tenants(&cache), [1, 3]);
        assert_eq!(cache.total_transitions(), 2);
    }

    #[test]
    fn transition_pressure_evicts_multiple_lru_entries_and_reclaims_revisions() {
        let mut cache = TzCache::new(window(), 5, 4).unwrap();
        for tenant in [1, 2, 3, 1] {
            cache.get_or_parse(tenant, "Custom/East", ZONE).unwrap();
        }
        let three = recurring();
        cache.get_or_parse(4, "Custom/East", &three).unwrap();
        assert_eq!(tenants(&cache), [1, 4]);
        assert_eq!(cache.total_transitions(), 4);
        cache.get_or_parse(4, "Custom/East", ZONE).unwrap();
        assert_eq!(cache.total_transitions(), 2);
        cache.get_or_parse(1, "Custom/East", &three).unwrap();
        assert_eq!(tenants(&cache), [4, 1]);
        assert_eq!(cache.total_transitions(), 4);
    }

    #[test]
    fn failed_admission_does_not_evict_replace_or_promote() {
        let mut cache = TzCache::new(window(), 2, 2).unwrap();
        for tenant in [1, 2] {
            cache.get_or_parse(tenant, "Custom/East", ZONE).unwrap();
        }
        assert_eq!(
            cache
                .get_or_parse(1, "Custom/East", &recurring())
                .unwrap_err(),
            CacheError::TransitionLimit
        );
        for invalid in [
            ZONE.replace("+0100", "+9900"),
            ZONE.replace("TZID:", "TZID:Custom/East\nTZID:"),
            ZONE.replace("East", "Ea\tst"),
            format!(" {ZONE}"),
            ZONE.replace("TZID:", "\nTZID:"),
            "x".repeat(MAX_COMPONENT_BYTES + 1),
        ] {
            assert!(cache.get_or_parse(1, "Custom/East", &invalid).is_err());
        }
        assert_eq!(tenants(&cache), [1, 2]);
        assert_eq!(cache.total_transitions(), 2);
        assert_eq!(
            cache.entries.front().unwrap().canonical_digest,
            canonical_digest(ZONE).unwrap()
        );
    }

    #[test]
    fn invalid_scope_control_characters_and_duplicate_ids_fail_closed() {
        let mut cache = TzCache::new(window(), 1, 1).unwrap();
        for ch in [
            '\0', '\t', '\u{061c}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}',
        ] {
            let raw = ZONE.replace("END:STANDARD", &format!("TZNAME:A{ch}B\nEND:STANDARD"));
            assert_eq!(
                cache.get_or_parse(1, "Custom/East", &raw).unwrap_err(),
                CacheError::Zone(ZoneError::InvalidComponent)
            );
        }
        for tenant in [0, -1] {
            assert_eq!(
                cache.get_or_parse(tenant, "Custom/East", ZONE).unwrap_err(),
                CacheError::InvalidTenant
            );
        }
        for tzid in [
            "",
            " A",
            "A/..",
            "A//B",
            "A\nB",
            "A\rB",
            "A\0B",
            "A\tB",
            "A\u{7f}",
            "A\u{85}",
            "A\u{202e}",
            &"A".repeat(MAX_TZID_BYTES + 1),
        ] {
            assert_eq!(
                cache.get_or_parse(1, tzid, ZONE).unwrap_err(),
                CacheError::Zone(ZoneError::InvalidTzid)
            );
        }
        assert_eq!(cache.zone_count(), 0);
        assert_eq!(
            validate_unique_tzids(&["A", "B", "A"]),
            Err(CacheError::DuplicateTzid)
        );
        assert_eq!(validate_unique_tzids(&["A", "a"]), Ok(()));
        assert_eq!(
            validate_unique_tzids(&["A"; MAX_CACHED_ZONES + 1]),
            Err(CacheError::Zone(ZoneError::InputLimit))
        );
    }

    #[test]
    fn utc_window_preserves_history_and_excludes_padding() {
        let mut cache = TzCache::new(window(), 1, 1).unwrap();
        let zone = cache.get_or_parse(1, "Custom/East", ZONE).unwrap();
        assert_eq!(zone.offset_at(window().start), Ok(Offset::UTC));
        assert_eq!(zone.offset_at(window().end), Err(ZoneError::OutOfRange));
        assert_eq!(zone.transitions().len(), 1);
        let earlier = ZONE.replace("20260601", "20251231");
        let zone = cache.get_or_parse(1, "Custom/East", &earlier).unwrap();
        assert_eq!(zone.offset_at(window().start).unwrap().seconds(), 3600);
        assert!(zone.transitions().is_empty());
        assert_eq!(cache.total_transitions(), 0);
        cache.get_or_parse(2, "Custom/East", &earlier).unwrap();
        assert_eq!(tenants(&cache), [2]);
    }

    #[test]
    fn window_must_leave_room_for_both_validator_margins() {
        let margin = SignedDuration::from_hours(36);
        let tick = SignedDuration::from_nanos(1);
        let first = Timestamp::MIN.checked_add(margin).unwrap();
        let last = Timestamp::MAX.checked_sub(margin).unwrap();
        let end = first.checked_add(tick).unwrap();
        let start = last.checked_sub(tick).unwrap();
        assert!(TzCache::new(first..end, 1, 1).is_ok());
        assert!(TzCache::new(start..last, 1, 1).is_ok());
        for range in [
            first.checked_sub(tick).unwrap()..end,
            start..last.checked_add(tick).unwrap(),
        ] {
            assert!(matches!(
                TzCache::new(range, 1, 1),
                Err(CacheError::Zone(ZoneError::OutOfRange))
            ));
        }
    }

    #[test]
    fn limits_are_checked_before_allocation() {
        for (zones, transitions) in [
            (0, 1),
            (1, 0),
            (MAX_CACHED_ZONES + 1, 1),
            (1, MAX_TOTAL_TRANSITIONS + 1),
            (usize::MAX, usize::MAX),
        ] {
            assert!(matches!(
                TzCache::new(window(), zones, transitions),
                Err(CacheError::InvalidLimits)
            ));
        }
        assert!(TzCache::new(window(), MAX_CACHED_ZONES, MAX_TOTAL_TRANSITIONS).is_ok());
        let at = window().start;
        assert!(matches!(
            TzCache::new(at..at, 1, 1),
            Err(CacheError::Zone(ZoneError::InvalidWindow))
        ));
    }
}
