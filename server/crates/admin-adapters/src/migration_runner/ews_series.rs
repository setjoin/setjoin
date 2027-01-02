//! A recurring EWS item owns one master and its detached VEVENTs. The
//! original slot, never the rescheduled start, identifies an exception.
use super::{format_pg_error, Type, WorkerTx};
use crate::ics::{self, Event};
use serde_json::json;
use std::collections::BTreeMap;

const INVALID: &str = "invalid EWS meeting series";

pub(super) struct Series {
    pub master: Event,
    // None means an EXDATE or a cancelled occurrence.
    pub exceptions: BTreeMap<i64, Option<Event>>,
}

pub(super) fn parse(data: &str) -> Result<Series, &'static str> {
    // Unfold before component splitting so a continuation cannot be mistaken
    // for a structural marker or dropped as calendar metadata.
    let data = ics::unfold(data).join("\n");
    let blocks = ics::split_components(&data);
    if blocks.is_empty()
        || blocks.len() > 4097
        || data
            .lines()
            .filter(|line| line.trim().eq_ignore_ascii_case("BEGIN:VEVENT"))
            .count()
            != blocks.len()
    {
        return Err(INVALID);
    }
    let mut master = None;
    let mut exceptions = BTreeMap::new();
    for block in blocks {
        // The shared feed parser tolerates invalid dates. Here, dropping one
        // would either manufacture a master or resurrect a deleted meeting.
        let mut ids = 0;
        let mut slots = 0;
        let mut excluded = 0;
        let mut rules = 0;
        let mut in_alarm = false;
        let mut times = [false; 2];
        for line in block.lines() {
            match line.trim() {
                "BEGIN:VALARM" if !in_alarm => {
                    in_alarm = true;
                    continue;
                }
                "END:VALARM" if in_alarm => {
                    in_alarm = false;
                    continue;
                }
                "BEGIN:VALARM" | "END:VALARM" => return Err(INVALID),
                _ if in_alarm => continue,
                _ => {}
            }
            let Some((key, value)) = line.trim_start().split_once(':') else {
                continue;
            };
            let mut parts = key.split(';');
            let name = parts.next().ok_or(INVALID)?.to_ascii_uppercase();
            match name.as_str() {
                "UID" if key == "UID" && value.trim() == value => ids += 1,
                "UID" | "RDATE" => return Err(INVALID),
                "RRULE" if key == "RRULE" && !value.is_empty() => rules += 1,
                "RRULE" => return Err(INVALID),
                "DTSTART" | "DTEND" => {
                    // The shared parser takes everything after TZID= as the
                    // zone name. Quotes or another parameter would select UTC.
                    let seen = &mut times[usize::from(name == "DTEND")];
                    if *seen || !key.starts_with(name.as_str()) {
                        return Err(INVALID);
                    }
                    *seen = true;
                    match (parts.next(), parts.next()) {
                        (None | Some("VALUE=DATE"), None) => {}
                        (Some(param), None) => {
                            let tz = param.strip_prefix("TZID=").ok_or(INVALID)?;
                            if tz.contains('"')
                                || (tz != "UTC" && matches!(ics::load_location(tz), ics::Zone::Utc))
                            {
                                return Err(INVALID);
                            }
                        }
                        _ => return Err(INVALID),
                    }
                }
                "RECURRENCE-ID" | "EXDATE" => {
                    for param in parts {
                        let (kind, val) = param.split_once('=').ok_or(INVALID)?;
                        if kind.eq_ignore_ascii_case("TZID") {
                            let tz = val.trim_matches('"');
                            if tz != "UTC" && matches!(ics::load_location(tz), ics::Zone::Utc) {
                                return Err(INVALID);
                            }
                        } else if !kind.eq_ignore_ascii_case("VALUE")
                            || !matches!(val, "DATE" | "DATE-TIME")
                        {
                            return Err(INVALID);
                        }
                    }
                    if name == "RECURRENCE-ID" {
                        slots += 1;
                    } else {
                        excluded += value.split(',').count();
                    }
                }
                _ => {}
            }
        }
        let event = ics::parse_component(&block).map_err(|_| INVALID)?;
        if in_alarm
            || event.component != "VEVENT"
            || ids != 1
            || event.uid.is_empty()
            || event.uid.contains(char::is_control)
            || !(0..i32::MAX).contains(&event.sequence)
            || rules > 1
            || slots != usize::from(event.recurrence_id.is_some())
            || excluded != event.exdates.len()
            || excluded > 4096
        {
            return Err(INVALID);
        }
        if let Some(slot) = event.recurrence_id {
            if rules != 0 || excluded != 0 || exceptions.insert(slot, Some(event)).is_some() {
                return Err(INVALID);
            }
        } else if master.replace(event).is_some() {
            return Err(INVALID);
        }
    }
    let master = master.ok_or(INVALID)?;
    for exception in exceptions.values_mut() {
        let event = exception.as_mut().ok_or(INVALID)?;
        if event.uid != master.uid {
            return Err(INVALID);
        }
        if event.status == "cancelled" {
            *exception = None;
        } else if !matches!((event.start,event.end), (Some(start),Some(end)) if start < end) {
            return Err(INVALID);
        } else if !master.timezone.is_empty() && matches!(event.timezone.as_str(), "" | "UTC") {
            // The parsed instants are already UTC. Keep the series display zone.
            event.timezone.clone_from(&master.timezone);
        }
    }
    // A detached VEVENT supersedes the matching master exclusion.
    for &slot in &master.exdates {
        exceptions.entry(slot).or_insert(None);
    }
    if (!exceptions.is_empty() && master.rrule.is_empty())
        || !matches!((master.start,master.end), (Some(start),Some(end)) if start < end)
    {
        return Err(INVALID);
    }
    Ok(Series { master, exceptions })
}

impl Series {
    fn occurrence_patch(&self, exception: &Option<Event>) -> (String, Option<i32>) {
        let patch = match exception {
            Some(event) => ics::events_to_json(std::slice::from_ref(event)),
            None => json!([{"excluded":true}]).to_string(),
        };
        // Explicit sequences preserve detached occurrences. The reducer
        // rejects a sequence older than the newly imported master.
        let sequence = exception
            .as_ref()
            .map(|event| event.sequence.max(self.master.sequence));
        (patch, sequence)
    }

    pub fn master_json(&self) -> Result<String, &'static str> {
        let raw = ics::events_to_json(std::slice::from_ref(&self.master));
        let [mut master]: [serde_json::Map<String, serde_json::Value>; 1] =
            serde_json::from_str(&raw).map_err(|_| INVALID)?;
        master.insert("sequence".into(), json!(self.master.sequence));
        serde_json::to_string(&[master]).map_err(|_| INVALID)
    }

    /// Run after rust_migration_apply_aux_object, before committing its
    /// receipt. Bind the master to THIS operation and the job's mailbox.
    pub async fn apply_exceptions(
        &self,
        tx: &mut WorkerTx,
        job: i64,
        mailbox: i64,
        operation: &str,
    ) -> Result<(), String> {
        for (&slot, exception) in &self.exceptions {
            let (patch, sequence) = self.occurrence_patch(exception);
            let when = jiff::Timestamp::from_second(slot)
                .map_err(|_| INVALID)?
                .to_string();
            let rows = tx.query(
                "SELECT (jmap_calendar_event_set_occurrence(c.mailbox_id, e.id, \
                   $5::text::timestamptz, 'this', $6::text::jsonb->0, j.user_id, $7, true)->>'ok')::boolean \
                 FROM migration_jobs j JOIN migration_object_operations op ON op.job_id=j.id \
                 JOIN calendar_events e ON e.id=op.target_id \
                 JOIN calendars c ON c.id=e.calendar_id AND c.mailbox_id=j.target_mailbox_id \
                 WHERE j.id=$1 AND j.target_mailbox_id=$2 AND op.operation_id=$3::text::uuid \
                   AND op.state='completed' AND op.target_kind='calendar_event' \
                   AND e.uid=$4 AND e.recurrence_override IS NULL",
                &[
                    (&job, Type::INT8),
                    (&mailbox, Type::INT8),
                    (&operation, Type::TEXT),
                    (&self.master.uid, Type::TEXT),
                    (&when, Type::TEXT),
                    (&patch, Type::TEXT),
                    (&sequence, Type::INT4),
                ],
            ).await.map_err(format_pg_error)?;
            if !matches!(rows.as_slice(), [row] if matches!(row.try_get::<_,bool>(0), Ok(true))) {
                return Err("EWS occurrence projection not confirmed".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "BEGIN:VEVENT\r\nUID:Case@source\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEXDATE:20261203T090000Z\r\nEND:VEVENT\r\n";
    const MOVED: &str = "BEGIN:VEVENT\r\nUID:Case@source\r\nRECURRENCE-ID:20261202T090000Z\r\nDTSTART:20261202T130000Z\r\nDTEND:20261202T140000Z\r\nEND:VEVENT\r\n";

    #[test]
    fn exception_keeps_master_uid_and_original_slot_even_when_first() -> Result<(), &'static str> {
        let series = parse(&format!("{MOVED}{MASTER}"))?;
        assert_eq!(series.master.uid, "Case@source");
        assert!(series.master_json()?.contains(r#""uid":"Case@source""#));
        let start = series.master.start.ok_or(INVALID)?;
        let moved = series
            .exceptions
            .get(&(start + 86400))
            .and_then(Option::as_ref)
            .ok_or(INVALID)?;
        assert_eq!(moved.uid, series.master.uid);
        assert_eq!(moved.recurrence_id, Some(start + 86400));
        assert_eq!(moved.start, Some(start + 86400 + 14400));
        assert!(matches!(
            series.exceptions.get(&(start + 172800)),
            Some(None)
        ));
        Ok(())
    }

    #[test]
    fn folded_properties_and_alarm_uids_use_logical_event_lines() -> Result<(), &'static str> {
        let folded = MASTER
            .replace("EXDATE:", "EXDA\r\n TE:")
            .replace(
                "20261203T090000Z",
                "20261203T090000Z,\r\n\t20261204T090000Z",
            )
            .replace(
                "END:VEVENT",
                "BEGIN:VALARM\r\nUID:alarm-id\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT",
            );
        let series = parse(&folded)?;
        assert_eq!(series.master.uid, "Case@source");
        assert_eq!(series.exceptions.len(), 2);
        assert!(series.exceptions.values().all(Option::is_none));
        for invalid in [
            MASTER.replace("EXDATE:", "RD\r\n ATE:"),
            MASTER.replace(
                "DTSTART:20261201T090000Z",
                "DTSTART;TZI\r\n D=Invalid/Zone:20261201T090000",
            ),
            MASTER.replace("EXDATE:", "EXDATE;TZID=Invalid/\r\n Zone:"),
            folded.replace("20261204T090000Z", "invalid"),
            folded.replace("END:VALARM", ""),
        ] {
            assert!(parse(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn quoted_or_extra_time_parameters_cannot_fall_back_to_utc() {
        for field in ["DTSTART", "DTEND"] {
            for params in [
                "TZID=\"UTC\"",
                "TZID=UTC;VALUE=DATE-TIME",
                "VALUE=DATE-TIME",
                "TZID=UTC;TZID=UTC",
            ] {
                let malformed = MASTER
                    .replace(&format!("{field}:"), &format!("{field};{params}:"))
                    .replace("Z\r\n", "\r\n");
                assert!(parse(&malformed).is_err());
            }
        }
    }

    #[test]
    fn utc_exception_inherits_zoned_master_and_sequence_floor() -> Result<(), &'static str> {
        let master = MASTER
            .replace(
                "DTSTART:20261201T090000Z",
                "SEQUENCE:2\r\nDTSTART;TZID=America/New_York:20261201T040000",
            )
            .replace(
                "DTEND:20261201T100000Z",
                "DTEND;TZID=America/New_York:20261201T050000",
            );
        let moved = MOVED.replace("DTSTART:", "SEQUENCE:0\r\nDTSTART:");
        let series = parse(&format!("{master}{moved}"))?;
        let slot = series.master.start.ok_or(INVALID)? + 86400;
        let exception = series.exceptions.get(&slot).ok_or(INVALID)?;
        assert_eq!(exception.as_ref().map(|event| event.sequence), Some(0));
        let (patch, sequence) = series.occurrence_patch(exception);
        assert_eq!(sequence, Some(2));
        assert!(patch.contains(r#""timeZone":"America/New_York""#));
        assert!(patch.contains(r#""start":"2026-12-02T13:00:00Z""#));
        assert_eq!(series.occurrence_patch(&None).1, None);
        Ok(())
    }

    #[test]
    fn cancelled_exception_excludes_the_original_slot() -> Result<(), &'static str> {
        let cancel = "BEGIN:VEVENT\r\nUID:Case@source\r\nRECURRENCE-ID:20261202T090000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n";
        let series = parse(&format!("{MASTER}{cancel}"))?;
        assert_eq!(series.exceptions.len(), 2);
        assert!(series.exceptions.values().all(Option::is_none));
        Ok(())
    }

    #[test]
    fn ambiguous_or_orphan_exceptions_never_become_new_series() {
        assert!(parse(MOVED).is_err());
        for extra in [
            MOVED.replace("Case", "case"),
            MOVED.replace("20261202T090000Z", "bad"),
            format!("{MOVED}{MOVED}"),
            MASTER.to_owned(),
        ] {
            assert!(parse(&format!("{MASTER}{extra}")).is_err());
        }
    }
}
