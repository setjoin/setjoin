//! Lossless recurrence fields for one decoded EWS meeting or iCalendar series.
//! The caller owns SOAP decoding, pattern-to-RRULE mapping, authorization and
//! non-recurrence metadata. Keep the original resource for those checks.
//! Both directions use the finite rule profile and limits of [crate::recurrence_guard].
//! A detached occurrence replaces its original slot even when also excluded.
//! Both entry points require a limit in 1..=4096, charged before exclusions,
//! and reject an empty effective schedule. No partial expansion is returned.

use crate::recurrence_guard::{
    self as guard, Event, Identity, Series, Start, MAX_EXDATES, MAX_OCCURRENCES, MAX_OVERRIDES,
    MAX_PAYLOAD_BYTES,
};
use guard::Denial;
use jiff::{tz::TimeZone, Timestamp};
use setjoin_http_wire::input::time::rfc3339;
use Denial::*;

/// EWS date-times must have an explicit offset and whole-second precision.
/// DATE values use UTC midnight with `all_day` set. An absent recurrence zone
/// means UTC. Supply an IANA name for rules anchored in local wall time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EwsSeries {
    pub uid: String,
    pub start: String,
    pub end: Option<String>,
    pub all_day: bool,
    pub recurrence_zone: Option<String>,
    /// RFC 5545 rule value without the property name.
    pub rrule: String,
    /// Original starts excluded by the master, including any replaced slots.
    pub exdates: Vec<String>,
    pub modified_occurrences: Vec<ModifiedOccurrence>,
}

/// OriginalStart is the RECURRENCE-ID, independent of the replacement Start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModifiedOccurrence {
    pub original_start: String,
    pub start: String,
    pub end: Option<String>,
}

/// One live occurrence, identified within the UID by its original UTC start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Occurrence {
    pub recurrence_id: Timestamp,
    pub start: Timestamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalSeries {
    pub ews: EwsSeries,
    /// Folded CRLF VEVENT fragments containing only recurrence and timing fields.
    pub ical: String,
    /// In original slot order. Moves never change the identity or order.
    pub occurrences: Vec<Occurrence>,
}

/// Canonicalize complete VEVENTs, optionally wrapped in VCALENDAR.
/// The limit counts original starts before applying any exceptions.
pub fn from_ical(payload: &[u8], limit: usize) -> Result<CanonicalSeries, Denial> {
    let lines = guard::logical_lines(payload)?;
    let mut uid = None;
    let mut status_seen = false;
    for line in &lines {
        let (name, value) = line.split_once(':').ok_or(InvalidCalendar)?;
        let property = name.split(';').next().ok_or(InvalidCalendar)?;
        if property.eq_ignore_ascii_case("UID") {
            if !guard::valid_uid(value) || uid.is_some_and(|old| old != value) {
                return Err(InvalidCalendar);
            }
            uid = Some(value);
        } else if property.eq_ignore_ascii_case("BEGIN") {
            status_seen = false;
        } else if property.eq_ignore_ascii_case("STATUS") {
            // A cancelled component must never turn into a live replacement.
            if status_seen
                || name != property
                || !(value.eq_ignore_ascii_case("CONFIRMED")
                    || value.eq_ignore_ascii_case("TENTATIVE"))
            {
                return Err(InvalidCalendar);
            }
            status_seen = true;
        }
    }
    let uid = uid.ok_or(InvalidCalendar)?;
    canonicalize(uid, &guard::parse_series(&lines, uid)?, limit)
}

/// Normalize a decoded series. Numeric offsets describe instants only.
/// A named recurrence zone determines subsequent civil starts across DST.
pub fn from_ews(input: &EwsSeries, limit: usize) -> Result<CanonicalSeries, Denial> {
    if !guard::valid_uid(&input.uid) {
        return Err(InvalidCalendar);
    }
    if input.exdates.len() > MAX_EXDATES || input.modified_occurrences.len() > MAX_OVERRIDES {
        return Err(LimitExceeded);
    }
    let zone = match input.recurrence_zone.as_deref() {
        None | Some("UTC") => TimeZone::UTC,
        Some(_) if input.all_day => return Err(InvalidZone),
        Some(name) => guard::named_zone(name, &mut None)?,
    };
    let parse = |s: &str| instant(s, input.all_day);
    let id = parse(&input.start)?;
    let wall = zone.to_datetime(id.at);
    if wall.year() < 1 || zone.to_ambiguous_timestamp(wall).unambiguous().ok() != Some(id.at) {
        return Err(InvalidTime);
    }
    let mut master = Event {
        uid: true,
        start: Some(Start { id, wall, zone }),
        end: input.end.as_deref().map(parse).transpose()?,
        rule: Some(&input.rrule),
        ..Event::default()
    };
    for raw in &input.exdates {
        if !master.exdates.insert(parse(raw)?) {
            return Err(DuplicateInstance);
        }
    }
    let mut series = Series::default();
    series.add(master)?;
    for change in &input.modified_occurrences {
        let id = parse(&change.start)?;
        series.add(Event {
            uid: true,
            recurrence_id: Some(parse(&change.original_start)?),
            start: Some(Start {
                id,
                wall: TimeZone::UTC.to_datetime(id.at),
                zone: TimeZone::UTC,
            }),
            end: change.end.as_deref().map(parse).transpose()?,
            ..Event::default()
        })?;
    }
    canonicalize(&input.uid, &series, limit)
}

fn instant(raw: &str, all_day: bool) -> Result<Identity, Denial> {
    if raw.len() > 35 || raw.starts_with("0000") || raw.ends_with("-00:00") {
        return Err(InvalidTime);
    }
    let at = rfc3339(raw).ok_or(InvalidTime)?;
    // XML Schema dateTime bounds numeric offsets at ±14:00. A DATE also
    // needs an unambiguous calendar day in the source and the UTC form.
    if !raw.ends_with('Z') {
        let (_, offset) = raw.rsplit_once(['+', '-']).ok_or(InvalidTime)?;
        if offset > "14:00" || (all_day && offset != "00:00") {
            return Err(InvalidTime);
        }
    }
    if at.subsec_nanosecond() != 0 || (all_day && at.as_second() % 86_400 != 0) {
        return Err(InvalidTime);
    }
    Ok(Identity { all_day, at })
}

fn canonicalize(uid: &str, series: &Series<'_>, limit: usize) -> Result<CanonicalSeries, Denial> {
    if !(1..=MAX_OCCURRENCES).contains(&limit) {
        return Err(LimitExceeded);
    }
    let master = series.master.as_ref().ok_or(OrphanInstance)?;
    let start = master.start.as_ref().ok_or(InvalidTime)?;
    let mut occurrences = Vec::new();
    let mut remaining = limit;
    series.validate(|id| {
        remaining = remaining.checked_sub(1).ok_or(LimitExceeded)?;
        let actual = match series.overrides.get(&id) {
            Some(change) => change.start,
            None if master.exdates.contains(&id) => return Ok(()),
            None => id.at,
        };
        occurrences.push(Occurrence {
            recurrence_id: id.at,
            start: actual,
        });
        Ok(())
    })?;
    if occurrences.is_empty() {
        return Err(InvalidCalendar);
    }

    let zone = start.zone.iana_name().ok_or(InvalidZone)?;
    let mut ews = EwsSeries {
        uid: uid.to_owned(),
        start: utc(start.id.at)?,
        end: master.end.map(|end| utc(end.at)).transpose()?,
        all_day: start.id.all_day,
        recurrence_zone: (zone != "UTC").then(|| zone.to_owned()),
        rrule: canonical_rule(master.rule.ok_or(InvalidRule)?),
        exdates: Vec::new(),
        modified_occurrences: Vec::new(),
    };
    let mut ical = String::new();
    let uid_line = format!("UID:{uid}");
    line(&mut ical, "BEGIN:VEVENT");
    line(&mut ical, &uid_line);
    if let Some(name) = &ews.recurrence_zone {
        // Changing this DTSTART to Z would shift the rule after a transition.
        line(
            &mut ical,
            &format!(
                "DTSTART;TZID={name}:{}",
                start.wall.strftime("%Y%m%dT%H%M%S")
            ),
        );
    } else {
        date_line(&mut ical, "DTSTART", start.id);
    }
    if let Some(end) = master.end {
        date_line(&mut ical, "DTEND", end);
    }
    line(&mut ical, &format!("RRULE:{}", ews.rrule));
    for &id in &master.exdates {
        ews.exdates.push(utc(id.at)?);
        date_line(&mut ical, "EXDATE", id);
    }
    line(&mut ical, "END:VEVENT");
    for (&id, change) in &series.overrides {
        ews.modified_occurrences.push(ModifiedOccurrence {
            original_start: utc(id.at)?,
            start: utc(change.start)?,
            end: change.end.map(utc).transpose()?,
        });
        line(&mut ical, "BEGIN:VEVENT");
        line(&mut ical, &uid_line);
        date_line(&mut ical, "RECURRENCE-ID", id);
        date_line(
            &mut ical,
            "DTSTART",
            Identity {
                at: change.start,
                ..id
            },
        );
        if let Some(at) = change.end {
            date_line(&mut ical, "DTEND", Identity { at, ..id });
        }
        line(&mut ical, "END:VEVENT");
    }
    if ical.len() > MAX_PAYLOAD_BYTES {
        return Err(LimitExceeded);
    }
    Ok(CanonicalSeries {
        ews,
        ical,
        occurrences,
    })
}

fn utc(at: Timestamp) -> Result<String, Denial> {
    if TimeZone::UTC.to_datetime(at).year() < 1 {
        return Err(InvalidTime);
    }
    Ok(at.to_string())
}

// Only called after the strict rule parser has checked names and uniqueness.
fn canonical_rule(rule: &str) -> String {
    let upper = rule.to_ascii_uppercase();
    let mut fields: Vec<_> = upper.split(';').collect();
    fields.sort_unstable_by_key(|field| (!field.starts_with("FREQ="), *field));
    fields.join(";")
}

fn date_line(out: &mut String, name: &str, id: Identity) {
    let wall = TimeZone::UTC.to_datetime(id.at);
    let value = if id.all_day {
        format!("{name};VALUE=DATE:{}", wall.strftime("%Y%m%d"))
    } else {
        format!("{name}:{}", wall.strftime("%Y%m%dT%H%M%SZ"))
    };
    line(out, &value);
}

// Fold by octets without splitting a UTF-8 code point (RFC 5545 §3.1).
fn line(out: &mut String, value: &str) {
    let mut width = 0;
    for ch in value.chars() {
        if width + ch.len_utf8() > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(ch);
        width += ch.len_utf8();
    }
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "BEGIN:VEVENT\nUID:Case:A\nDTSTART:20240228T230000Z\n\
        DTEND:20240229T000000Z\nRRULE:FREQ=DAILY;COUNT=4\nEND:VEVENT\n";

    fn moved(id: &str) -> String {
        format!(
            "BEGIN:VEVENT\nUID:Case:A\nRECURRENCE-ID:{id}\n\
            DTSTART:20240305T120000Z\nDTEND:20240305T130000Z\nEND:VEVENT\n"
        )
    }

    fn example() -> EwsSeries {
        EwsSeries {
            uid: "Case:A".into(),
            start: "2024-02-29T00:00:00+01:00".into(),
            end: Some("2024-02-29T00:00:00Z".into()),
            all_day: false,
            recurrence_zone: None,
            rrule: "count=4;freq=daily".into(),
            exdates: vec![
                "2024-03-02T01:00:00+02:00".into(),
                "2024-02-29T23:00:00Z".into(),
            ],
            modified_occurrences: vec![ModifiedOccurrence {
                original_start: "2024-02-29T18:00:00-05:00".into(),
                start: "2024-03-05T17:30:00+05:30".into(),
                end: Some("2024-03-05T13:00:00.000Z".into()),
            }],
        }
    }

    fn round_trip(series: &CanonicalSeries) {
        assert_eq!(&from_ews(&series.ews, MAX_OCCURRENCES).unwrap(), series);
        assert_eq!(
            &from_ical(series.ical.as_bytes(), MAX_OCCURRENCES).unwrap(),
            series
        );
    }

    #[test]
    fn moves_supersede_deletions_without_losing_the_original_key() {
        let result = from_ews(&example(), 4).unwrap();
        let expected = MASTER.replace(
            "END:VEVENT",
            "EXDATE:20240229T230000Z\nEXDATE:20240301T230000Z\nEND:VEVENT",
        );
        let expected = format!("{expected}{}", moved("20240229T230000Z"));
        assert_eq!(result.ical, expected.replace('\n', "\r\n"));
        assert_eq!(result.ews.uid, "Case:A");
        assert_eq!(result.ews.start, "2024-02-28T23:00:00Z");
        assert_eq!(
            result.ews.exdates,
            ["2024-02-29T23:00:00Z", "2024-03-01T23:00:00Z"]
        );
        let change = &result.ews.modified_occurrences[0];
        assert_eq!(change.original_start, "2024-02-29T23:00:00Z");
        assert_eq!(change.start, "2024-03-05T12:00:00Z");
        assert_eq!(change.end.as_deref(), Some("2024-03-05T13:00:00Z"));
        let live: Vec<_> = result
            .occurrences
            .iter()
            .map(|o| (o.recurrence_id.to_string(), o.start.to_string()))
            .collect();
        assert_eq!(
            live,
            [
                (
                    "2024-02-28T23:00:00Z".to_owned(),
                    "2024-02-28T23:00:00Z".to_owned()
                ),
                (change.original_start.clone(), change.start.clone()),
                (
                    "2024-03-02T23:00:00Z".to_owned(),
                    "2024-03-02T23:00:00Z".to_owned()
                ),
            ]
        );
        round_trip(&result);
    }

    #[test]
    fn order_folding_and_property_case_do_not_change_the_result() {
        let a = moved("20240229T230000Z");
        let b = moved("20240302T230000Z");
        let master = MASTER.replace(
            "END:VEVENT",
            "exdate:20240301T230000Z,\n 20240228T230000Z\nEND:VEVENT",
        );
        let payload = format!("BEGIN:VCALENDAR\nVERSION:2.0\n{b}{master}{a}END:VCALENDAR\n");
        let result = from_ical(payload.as_bytes(), 4).unwrap();
        let other =
            format!("{master}{a}{b}").replace("20240301T230000Z,\n ", "20240301T230000Z\nEXDATE:");
        assert_eq!(from_ical(other.as_bytes(), 4).unwrap(), result);
        assert_eq!(result.occurrences.len(), 2);
        assert_eq!(result.occurrences[0].start, result.occurrences[1].start);
        assert_ne!(
            result.occurrences[0].recurrence_id,
            result.occurrences[1].recurrence_id
        );
        round_trip(&result);
    }

    #[test]
    fn named_zone_preserves_civil_rule_but_keys_are_utc() {
        let input = "BEGIN:VEVENT\nUID:dst\nDTSTART;TZID=America/New_York:20260307T090000\n\
            RRULE:FREQ=DAILY;UNTIL=20260309T130000Z\nEXDATE;TZID=America/New_York:20260308T090000\nEND:VEVENT";
        let result = from_ical(input.as_bytes(), 3).unwrap();
        assert_eq!(result.ews.start, "2026-03-07T14:00:00Z");
        assert_eq!(result.ews.exdates, ["2026-03-08T13:00:00Z"]);
        assert_eq!(
            result.occurrences[1].start.to_string(),
            "2026-03-09T13:00:00Z"
        );
        assert!(result
            .ical
            .contains("DTSTART;TZID=America/New_York:20260307T090000"));
        round_trip(&result);
        let duplicate = input.replace("END:VEVENT", "EXDATE:20260308T130000Z\nEND:VEVENT");
        assert_eq!(from_ical(duplicate.as_bytes(), 3), Err(DuplicateInstance));
        let local = "BEGIN:VEVENT\nUID:dst\nRECURRENCE-ID;TZID=America/New_York:20260308T090000\n\
            DTSTART:20260308T140000Z\nEND:VEVENT\n";
        let absolute = local.replace(
            ";TZID=America/New_York:20260308T090000",
            ":20260308T130000Z",
        );
        let duplicate = format!("{local}{absolute}{input}");
        assert_eq!(from_ical(duplicate.as_bytes(), 3), Err(DuplicateInstance));
        for wall in ["20260308T023000", "20261101T013000"] {
            let bad = input.replace("20260307T090000", wall);
            assert_eq!(from_ical(bad.as_bytes(), 3), Err(InvalidTime));
        }
    }

    #[test]
    fn date_is_distinct_from_midnight_and_leap_years_skip_invalid_days() {
        let payload = "BEGIN:VEVENT\nUID:d\nDTSTART;VALUE=DATE:20240229\n\
            RRULE:FREQ=YEARLY;COUNT=3\nEXDATE;VALUE=DATE:20280229\nEND:VEVENT";
        let result = from_ical(payload.as_bytes(), 3).unwrap();
        assert!(result.ews.all_day);
        assert_eq!(
            result.occurrences[1].start.to_string(),
            "2032-02-29T00:00:00Z"
        );
        round_trip(&result);
        let mixed = payload.replace(";VALUE=DATE:20280229", ":20280229T000000Z");
        assert_eq!(from_ical(mixed.as_bytes(), 3), Err(OrphanInstance));
        let mut bad = result.ews;
        bad.start = "2024-02-29T00:00:01Z".into();
        assert_eq!(from_ews(&bad, 3), Err(InvalidTime));
    }

    #[test]
    fn conflicting_and_orphaned_exceptions_fail_as_a_unit() {
        let detached = moved("20240229T230000Z");
        assert_eq!(from_ical(detached.as_bytes(), 4), Err(OrphanInstance));
        let duplicate = format!("{detached}{MASTER}{detached}");
        assert_eq!(from_ical(duplicate.as_bytes(), 4), Err(DuplicateInstance));
        for id in ["20240227T230000Z", "20240229T230001Z", "20240303T230000Z"] {
            let input = format!("{MASTER}{}", moved(id));
            assert_eq!(from_ical(input.as_bytes(), 4), Err(OrphanInstance));
        }
        let mut ews = example();
        let mut other = ews.modified_occurrences[0].clone();
        other.original_start = "2024-02-29T23:00:00Z".into();
        other.start = "2024-03-04T13:00:00Z".into();
        ews.modified_occurrences.push(other);
        assert_eq!(from_ews(&ews, 4), Err(DuplicateInstance));
        ews.modified_occurrences.clear();
        ews.exdates.push("2024-03-01T23:00:00Z".into());
        assert_eq!(from_ews(&ews, 4), Err(DuplicateInstance));
        ews.exdates[2] = "2024-03-03T23:00:00Z".into();
        assert_eq!(from_ews(&ews, 4), Err(OrphanInstance));
    }

    #[test]
    fn invalid_components_are_never_repaired_or_dropped() {
        let detached = moved("20240229T230000Z");
        for input in [
            String::new(),
            format!("{MASTER}{MASTER}"),
            format!("{MASTER}{}", detached.replace("Case:A", "case:A")),
            format!(
                "{MASTER}{}",
                detached.replace("END:VEVENT", "STATUS:CANCELLED\nEND:VEVENT")
            ),
            format!(
                "{MASTER}{}",
                detached.replace("END:VEVENT", "RRULE:FREQ=DAILY;COUNT=1\nEND:VEVENT")
            ),
            format!(
                "{MASTER}{}",
                detached.replace("END:VEVENT", "RECURRENCE-ID:20240229T230000Z\nEND:VEVENT")
            ),
            MASTER.replace("Case:A", " "),
            MASTER.replace("Case:A", "Case:A\nUID:Case:A"),
            MASTER.replace(
                "END:VEVENT",
                "STATUS:CONFIRMED\nSTATUS:TENTATIVE\nEND:VEVENT",
            ),
            MASTER.replace("END:VEVENT", "EXDATE:20240228T230000Z,\nEND:VEVENT"),
            MASTER.replace("END:VEVENT", "EXDATE:\nEND:VEVENT"),
            MASTER.replace("END:VEVENT", "RDATE:20240306T230000Z\nEND:VEVENT"),
            MASTER.replace("20240228T230000Z", "20240228T230000"),
            MASTER.replace("20240229T000000Z", "20240228T230000Z"),
            MASTER.replace("20240228T230000Z", "20240230T230000Z"),
        ] {
            assert!(from_ical(input.as_bytes(), 4).is_err(), "{input:?}");
        }
        assert_eq!(from_ical(&[0xff], 4), Err(InvalidCalendar));
    }

    #[test]
    fn ews_precision_invalid_offsets_and_overflow_are_rejected() {
        for raw in [
            "",
            "2024-02-29T00:00:00",
            "2024-02-29T00:00:00-00:00",
            "2024-02-29T00:00:00+24:00",
            "2024-02-29T00:00:00-14:01",
            "2024-02-29T00:00:00.000000001Z",
            "2024-02-29T00:00:60Z",
            "2024-02-29T00:00:00Z[UTC]",
            "0001-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59-14:00",
        ] {
            let mut ews = example();
            ews.modified_occurrences[0].start = raw.into();
            assert_eq!(from_ews(&ews, 4), Err(InvalidTime), "{raw}");
        }
        let mut ews = example();
        ews.recurrence_zone = Some("Missing/Nowhere".into());
        assert_eq!(from_ews(&ews, 4), Err(InvalidZone));
    }

    #[test]
    fn negative_epoch_and_maximum_offset_are_exact() {
        let ews = EwsSeries {
            uid: "early".into(),
            start: "1970-01-01T13:59:59+14:00".into(),
            end: None,
            all_day: false,
            recurrence_zone: None,
            rrule: "FREQ=WEEKLY;INTERVAL=2;COUNT=2".into(),
            exdates: Vec::new(),
            modified_occurrences: Vec::new(),
        };
        let result = from_ews(&ews, 2).unwrap();
        assert_eq!(result.occurrences[0].start.as_second(), -1);
        assert_eq!(result.occurrences[1].start.as_second(), 14 * 86_400 - 1);
        round_trip(&result);
    }

    #[test]
    fn limits_charge_original_starts_and_never_return_a_prefix() {
        for cap in [0, 3, MAX_OCCURRENCES + 1, usize::MAX] {
            assert_eq!(from_ews(&example(), cap), Err(LimitExceeded));
        }
        let full = MASTER.replace("COUNT=4", &format!("COUNT={MAX_OCCURRENCES}"));
        assert_eq!(
            from_ical(full.as_bytes(), MAX_OCCURRENCES)
                .unwrap()
                .occurrences
                .len(),
            MAX_OCCURRENCES
        );
        for bad in [
            "COUNT=0",
            "COUNT=4097",
            "COUNT=18446744073709551616",
            "COUNT=2;COUNT=2",
            "COUNT=2;UNTIL=20240301T230000Z",
            "INTERVAL=2",
            "INTERVAL=3660;COUNT=12",
            "UNTIL=99991231T000000Z",
        ] {
            let input = MASTER.replace("COUNT=4", bad);
            assert!(
                from_ical(input.as_bytes(), MAX_OCCURRENCES).is_err(),
                "{bad}"
            );
        }
        let empty = MASTER.replace("COUNT=4", "COUNT=1\nEXDATE:20240228T230000Z");
        assert_eq!(from_ical(empty.as_bytes(), 1), Err(InvalidCalendar));
        let mut ews = example();
        ews.exdates = vec![String::new(); MAX_EXDATES + 1];
        assert_eq!(from_ews(&ews, 4), Err(LimitExceeded));
    }

    #[test]
    fn unicode_uid_folds_by_octet_and_is_never_trimmed_or_truncated() {
        let mut ews = example();
        ews.uid = "é".repeat(guard::MAX_UID_BYTES / 2);
        let result = from_ews(&ews, 4).unwrap();
        assert!(result.ical.lines().all(|s| s.len() <= 75));
        round_trip(&result);
        for uid in ["", " trailing ", "x\r\nRRULE:FREQ=DAILY", "x;y", "x,y"] {
            ews.uid = uid.into();
            assert_eq!(from_ews(&ews, 4), Err(InvalidCalendar));
        }
        ews.uid = "x".repeat(guard::MAX_UID_BYTES + 1);
        assert_eq!(from_ews(&ews, 4), Err(InvalidCalendar));
    }
}
