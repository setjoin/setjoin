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
    let blocks = ics::split_components(data);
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
        for line in block.lines().filter(|s| !s.starts_with([' ', '\t'])) {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let mut parts = key.split(';');
            let name = parts.next().ok_or(INVALID)?.to_ascii_uppercase();
            match name.as_str() {
                "UID" if key == "UID" && value.trim() == value => ids += 1,
                "UID" | "RDATE" => return Err(INVALID),
                "RRULE" if key == "RRULE" && !value.is_empty() => rules += 1,
                "RRULE" => return Err(INVALID),
                "RECURRENCE-ID" | "EXDATE" | "DTSTART" | "DTEND" => {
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
                    } else if name == "EXDATE" {
                        excluded += value.split(',').count();
                    }
                }
                _ => {}
            }
        }
        let event = ics::parse_component(&block).map_err(|_| INVALID)?;
        if event.component != "VEVENT"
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
        let event = exception.as_ref().ok_or(INVALID)?;
        if event.uid != master.uid {
            return Err(INVALID);
        }
        if event.status == "cancelled" {
            *exception = None;
        } else if !matches!((event.start,event.end), (Some(start),Some(end)) if start < end) {
            return Err(INVALID);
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
            let patch = match exception {
                Some(event) => ics::events_to_json(std::slice::from_ref(event)),
                None => json!([{"excluded":true}]).to_string(),
            };
            let when = jiff::Timestamp::from_second(slot)
                .map_err(|_| INVALID)?
                .to_string();
            // An explicit sequence preserves a detached occurrence even when
            // its visible fields happen to match the generated occurrence.
            let sequence = exception.as_ref().map(|event| event.sequence);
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
