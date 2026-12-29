//! Round-trip actual GET bytes through the mounted PUT handler. Seed rows
//! independently so omissions in one direction cannot mask the other.
use super::{
    clock, effects::occurrence_journal, BoxError, Delta, Driver, RequestData, Watch, Window, CAL,
};
use crate::calendar_mail_checks::increment;
use crate::dav_checks::empty;
use crate::dav_live::REQUEST_ID;
use serde_json::json;
use setjoin_conformance::check;

const SLOT: &str = "2026-12-02T09:00:00+00:00";
const EXDATE: &str = "EXDATE:20261202T090000Z\r\n";
const RULE: &str = "RRULE:FREQ=DAILY;COUNT=4\r\n";
const RDATE: &str = "RDATE:20261202T090000Z\r\n";

// RFC 5545 sections 3.2.19 and 3.3.5. Keep the literal client time fields
// separate from the expected wire projection and UTC database instants.
pub(super) struct TimedMove {
    pub(super) first: &'static str,
    pub(super) day: &'static str,
    pub(super) zone: &'static str,
    pub(super) start: &'static str,
    pub(super) end: &'static str,
    pub(super) transp: &'static str,
    request: &'static str,
    projected: &'static str,
}

pub(super) fn timed_move(label: &str) -> Option<TimedMove> {
    Some(match label {
        "new-york-fold" => TimedMove {
            first: "2026-10-31",
            day: "2026-11-01",
            zone: "America/New_York",
            start: "2026-11-01T04:30:00+00:00",
            end: "2026-11-01T06:30:00+00:00",
            transp: "OPAQUE",
            request: "DTSTART;TZID=America/New_York:20261101T003000\r\nDTEND:20261101T063000Z",
            projected: "DTSTART;TZID=America/New_York:20261101T003000\r\nDTEND:20261101T063000Z",
        },
        "london-winter" => TimedMove {
            first: "2026-12-01",
            day: "2026-12-02",
            zone: "Europe/London",
            start: "2026-12-02T11:00:00+00:00",
            end: "2026-12-02T12:00:00+00:00",
            transp: "OPAQUE",
            request: "DTSTART;TZID=Europe/London;VALUE=DATE-TIME:20261202T110000\r\n\
                      DTEND:20261202T120000Z",
            projected: "DTSTART;TZID=Europe/London:20261202T110000\r\n\
                        DTEND;TZID=Europe/London:20261202T120000",
        },
        "london-summer" => TimedMove {
            first: "2026-07-01",
            day: "2026-07-02",
            zone: "Europe/London",
            start: "2026-07-02T10:00:00+00:00",
            end: "2026-07-02T11:00:00+00:00",
            transp: "TRANSPARENT",
            request: "DTSTART;VALUE=DATE-TIME;TZID=Europe/London:20260702T110000\r\n\
                      DTEND;TZID=Europe/London;VALUE=DATE-TIME:20260702T120000\r\n\
                      TRANSP:TRANSPARENT",
            projected: "DTSTART;TZID=Europe/London:20260702T110000\r\n\
                        DTEND;TZID=Europe/London:20260702T120000",
        },
        _ => return None,
    })
}

impl TimedMove {
    fn input(&self) -> String {
        let first = self.first.replace('-', "");
        let day = self.day.replace('-', "");
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:roundtrip\r\n\
             SUMMARY:CAL4 write\r\nDTSTART:{first}T090000Z\r\nDTEND:{first}T100000Z\r\n\
             RRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:roundtrip\r\n\
             SUMMARY:Changed occurrence\r\nRECURRENCE-ID:{day}T090000Z\r\n{}\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n",
            self.request
        )
    }

    pub(super) fn calendar(&self, master_stamp: &str, move_stamp: &str) -> String {
        let first = self.first.replace('-', "");
        let day = self.day.replace('-', "");
        // Annual US and UK rules projected onto the reference year 1970.
        let rules = match self.zone {
            "America/New_York" => {
                "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n\
                 RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n\
                 TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nTZNAME:EST\r\nEND:STANDARD\r\n\
                 BEGIN:DAYLIGHT\r\nDTSTART:19700308T020000\r\n\
                 RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n\
                 TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nTZNAME:EDT\r\nEND:DAYLIGHT\r\n"
            }
            _ => {
                "BEGIN:STANDARD\r\nDTSTART:19701025T020000\r\n\
                 RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n\
                 TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0000\r\nTZNAME:GMT\r\nEND:STANDARD\r\n\
                 BEGIN:DAYLIGHT\r\nDTSTART:19700329T010000\r\n\
                 RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n\
                 TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0100\r\nTZNAME:BST\r\nEND:DAYLIGHT\r\n"
            }
        };
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Mailserver//CalDAV//EN\r\n\
             BEGIN:VTIMEZONE\r\nTZID:{}\r\n{rules}END:VTIMEZONE\r\n\
             BEGIN:VEVENT\r\nDTSTAMP:{master_stamp}\r\nSEQUENCE:0\r\nUID:roundtrip\r\n\
             SUMMARY:CAL4 write\r\nDTSTART:{first}T090000Z\r\nDTEND:{first}T100000Z\r\n\
             STATUS:CONFIRMED\r\nTRANSP:OPAQUE\r\nRRULE:FREQ=DAILY;COUNT=2\r\n\
             EXDATE:{day}T090000Z\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nDTSTAMP:{move_stamp}\r\nSEQUENCE:1\r\nUID:roundtrip\r\n\
             SUMMARY:Changed occurrence\r\n{}\r\nSTATUS:CONFIRMED\r\nTRANSP:{}\r\n\
             RECURRENCE-ID:{day}T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            self.zone, self.projected, self.transp
        )
    }

    async fn drive(&self, driver: &Driver<'_>, label: &str) -> Result<(), BoxError> {
        let path = format!("/caldav/{CAL}/roundtrip.ics");
        let headers = [("content-type", "text/calendar".to_owned())];
        let put = RequestData::new("PUT", &path, &self.input(), &headers)?;
        let created = driver.exchange(&put, "put", label, None).await?;
        let get = RequestData::new("GET", &path, "", &[])?;
        let reply = driver.exchange(&get, "get", label, None).await?;
        let body = std::str::from_utf8(&reply.body)?;
        let tag = reply
            .headers
            .get("etag")
            .ok_or("missing GET ETag")?
            .to_str()?;
        check::header(&created.headers, "etag", Some(tag))?;
        let query = super::inputs::spec("query", "success");
        let report = RequestData::new(query.method, &query.path, &query.body, &query.headers)?;
        driver.exchange(&report, "query", label, None).await?;

        let user = driver.a.user;
        if self.transp == "TRANSPARENT" {
            for invalid in ["TRANSP:UNKNOWN", "TRANSP:TRANSPARENT\r\nTRANSP:OPAQUE"] {
                let invalid = body.replace("TRANSP:TRANSPARENT", invalid);
                driver
                    .put_master(user, Some(tag), &invalid, Put::Rejected(400))
                    .await?;
            }
        }
        let start = format!("DTSTART;TZID={}", self.zone);
        for suffix in [";VALUE", ";VALUE=PERIOD"] {
            let invalid = body.replace(&start, &format!("{start}{suffix}"));
            driver
                .put_master(user, Some(tag), &invalid, Put::Rejected(400))
                .await?;
        }
        driver
            .put_master(user, Some(tag), body, Put::Unchanged)
            .await?;
        let fresh = driver.exchange(&get, "get", label, None).await?;
        if self.transp == "TRANSPARENT" {
            let tag = fresh
                .headers
                .get("etag")
                .ok_or("missing GET ETag")?
                .to_str()?;
            let omitted = body.replace("TRANSP:TRANSPARENT\r\n", "");
            driver
                .put_master(user, Some(tag), &omitted, Put::Unchanged)
                .await?;
            driver.exchange(&get, "get", label, None).await?;
        }
        Ok(())
    }
}

#[tokio::test]
async fn new_york_later_fold_end_survives_get_report_and_put() -> Result<(), BoxError> {
    super::run("roundtrip", "new-york-fold", None).await
}

#[tokio::test]
async fn london_endpoint_parameters_survive_get_report_and_put() -> Result<(), BoxError> {
    super::run("roundtrip", "london-winter", None).await?;
    super::run("roundtrip", "london-summer", None).await
}

#[tokio::test]
async fn task_exclusions_without_duration_survive_get_put() -> Result<(), BoxError> {
    super::run("roundtrip", "task-rule", None).await?;
    super::run("roundtrip", "task-rdate", None).await
}

#[tokio::test]
async fn hidden_moves_survive_rejected_get_put() -> Result<(), BoxError> {
    super::run("roundtrip", "moved-task", None).await?;
    super::run("roundtrip", "moved-rdate", None).await
}

#[tokio::test]
async fn visible_move_requires_explicit_cancellation() -> Result<(), BoxError> {
    super::run("roundtrip", "moved-event", None).await
}

#[tokio::test]
async fn malformed_series_replacements_leave_the_resource_and_effects_intact(
) -> Result<(), BoxError> {
    super::run("roundtrip", "moved-invalid", None).await
}

#[tokio::test]
async fn existing_and_new_exdates_commit_together() -> Result<(), BoxError> {
    super::run("roundtrip", "mixed", None).await
}

#[tokio::test]
async fn instant_event_and_resource_rsvp_survive_get_put() -> Result<(), BoxError> {
    super::run("roundtrip", "instant", None).await
}

async fn seed(driver: &Driver<'_>, label: &str) -> Result<(), BoxError> {
    let task = matches!(label, "task-rule" | "task-rdate" | "moved-task");
    let rdate = matches!(label, "task-rdate" | "moved-rdate");
    let instant = label == "instant";
    let kind = if task { "VTODO" } else { "VEVENT" };
    let status = if task { "needs-action" } else { "confirmed" };
    let end = match label {
        "instant" => Some("2026-12-01T09:00:00Z"),
        _ if task => None,
        _ => Some("2026-12-01T10:00:00Z"),
    };
    let rule = (!rdate && !instant).then_some("FREQ=DAILY;COUNT=4");
    let master: i64 = driver
        .owner
        .query_one(
            "INSERT INTO calendar_events(calendar_id,uid,component_type,title,description,location,
             start_at,end_at,timezone,status,rrule,rdate,exdate,is_meeting,etag)
         SELECT c.id,'roundtrip',$3,'Master','','','2026-12-01T09:00:00Z',$4::text::timestamptz,
                'UTC',$5,$6,CASE WHEN $7 THEN ARRAY['2026-12-02T09:00:00Z'::timestamptz] END,
                CASE WHEN NOT $8 THEN ARRAY['2026-12-02T09:00:00Z'::timestamptz] END,$8,'initial'
         FROM calendars c WHERE c.id=$1 AND c.mailbox_id=$2 RETURNING id",
            &[
                &CAL,
                &driver.a.mailbox,
                &kind,
                &end,
                &status,
                &rule,
                &rdate,
                &instant,
            ],
        )
        .await?
        .try_get(0)?;
    if label.starts_with("moved-") {
        driver.owner.query_one(
            "INSERT INTO calendar_events(calendar_id,uid,component_type,title,description,location,
                 start_at,end_at,timezone,status,parent_event_uid,recurrence_override,etag)
             SELECT e.calendar_id,e.uid,e.component_type,'Moved','','','2026-12-02T11:00:00Z',
                    '2026-12-02T12:00:00Z','UTC',e.status,e.uid,e.exdate[1],'detached'
             FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id
             WHERE e.id=$1 AND c.mailbox_id=$2 RETURNING id",
            &[&master, &driver.a.mailbox],
        ).await?;
    }
    if instant {
        driver
            .owner
            .query_one(
                "INSERT INTO event_attendees(event_id,email,name,role,status,rsvp)
             SELECT e.id,'room@example.test','Room','resource','accepted',false
             FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id
             WHERE e.id=$1 AND c.mailbox_id=$2 RETURNING id",
                &[&master, &driver.a.mailbox],
            )
            .await?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Put {
    Rejected(u16),
    Unchanged,
    AddExdate,
    CancelMove,
}

impl Driver<'_> {
    async fn get_master(&self) -> Result<(String, String), BoxError> {
        let path = format!("/caldav/{CAL}/roundtrip.ics");
        let get = RequestData::new("GET", &path, "", &[])?;
        let reply = get.send(self.address, self.a.user).await?;
        let tag = reply
            .headers
            .get("etag")
            .ok_or("missing GET ETag")?
            .to_str()?;
        reply.api(
            REQUEST_ID,
            200,
            Some("text/calendar; charset=utf-8"),
            &[("etag", tag)],
        )?;
        Ok((std::str::from_utf8(&reply.body)?.to_owned(), tag.to_owned()))
    }

    async fn put_master(
        &self,
        user: i64,
        tag: Option<&str>,
        body: &str,
        outcome: Put,
    ) -> Result<(), BoxError> {
        let uid = if tag.is_some() { "roundtrip" } else { "create" };
        let path = format!("/caldav/{CAL}/{uid}.ics");
        let mut headers = vec![("content-type", "text/calendar".to_owned())];
        if let Some(tag) = tag {
            headers.push(("if-match", tag.to_owned()));
        }
        let request = RequestData::new("PUT", &path, body, &headers)?;
        let watch = Watch::start(
            self.owner,
            self.db,
            "calendar",
            self.a.mailbox,
            self.b.mailbox,
        )
        .await?;
        let mut expected = self.snapshot().await?;
        let start = clock(self.owner).await?;
        let reply = request.send(self.address, user).await?;
        let window = Window(start, clock(self.owner).await?);
        let after = self.snapshot().await?;
        let mut changes = Delta::default();
        if let Put::Rejected(status) = outcome {
            empty(&reply, status, &[])?;
        } else {
            // The first event is the independently seeded master. The only
            // permitted changes are version metadata and the named exception.
            let saved = &after["events"][0];
            let etag = saved["etag"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("missing saved ETag")?;
            let quoted = format!("\"{etag}\"");
            if tag == Some(quoted.as_str()) {
                return Err("PUT did not rotate the master ETag".into());
            }
            empty(&reply, 204, &[("etag", &quoted)])?;
            let master = &mut expected["events"][0];
            let id = master["id"].as_i64().ok_or("missing master")?;
            master["etag"] = json!(etag);
            let stamp = window.stamp(&saved["updated_at"])?;
            master["updated_at"] = stamp.clone();
            increment(&mut master["jmap_state"])?;
            if outcome == Put::AddExdate {
                master["exdate"] = json!([SLOT, "2026-12-03T09:00:00+00:00"]);
            }
            if matches!(outcome, Put::AddExdate | Put::CancelMove) {
                let detached = if outcome == Put::CancelMove {
                    let moved = expected["events"][1]["id"]
                        .as_i64()
                        .ok_or("missing moved event")?;
                    Some((moved, "destroyed"))
                } else {
                    None
                };
                occurrence_journal(&mut expected, self.a.mailbox, id, uid, &stamp, detached)?;
            }
            if outcome == Put::CancelMove {
                expected["events"]
                    .as_array_mut()
                    .ok_or("events")?
                    .truncate(1);
            }
            if !expected["attendees"]
                .as_array()
                .ok_or("attendees")?
                .is_empty()
            {
                // The update reducer replaces the roster with new row IDs.
                let new_id = after["attendees"][0]["id"]
                    .as_i64()
                    .filter(|id| *id > 0)
                    .ok_or("missing resource")?;
                expected["attendees"][0]["id"] = json!(new_id);
            }
            let calendar = &mut expected["calendars"][0];
            calendar["updated_at"] = window.stamp(&after["calendars"][0]["updated_at"])?;
            let mut events = vec!["event_updated"];
            if matches!(outcome, Put::AddExdate | Put::CancelMove) {
                events.push("event_destroyed");
            }
            for kind in events {
                increment(&mut calendar["jmap_state"])?;
                changes
                    .events
                    .push(json!({"event":kind, "event_id":id, "calendar_id":CAL}));
                changes
                    .bells
                    .push(format!("mailbox:{}:0:Calendar", self.a.mailbox));
            }
        }
        check::same("roundtrip", &expected, &after)?;
        watch.finish(self.owner, &window, changes).await
    }
}

pub(super) async fn drive(driver: &Driver<'_>, label: &str) -> Result<(), BoxError> {
    if let Some(case) = timed_move(label) {
        return case.drive(driver, label).await;
    }
    seed(driver, label).await?;
    let (body, initial) = driver.get_master().await?;
    let user = driver.a.user;
    let tag = Some(initial.as_str());
    if initial != "\"initial\"" || !body.contains("DTSTART:20261201T090000Z\r\n") {
        return Err("GET lost the master version or start".into());
    }
    if label == "instant" {
        let wire = body.replace("\r\n ", "");
        if wire.contains("DTEND")
            || !wire.contains(
                "ROLE=NON-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=FALSE:mailto:room@example.test\r\n",
            )
        {
            return Err("GET lost instant timing or resource preferences".into());
        }
        return driver.put_master(user, tag, &body, Put::Unchanged).await;
    }
    let dates = if matches!(label, "task-rdate" | "moved-rdate") {
        RDATE
    } else {
        RULE
    };
    if !body.contains(EXDATE) || !body.contains(dates) {
        return Err("GET lost recurrence dates or exclusion".into());
    }
    match label {
        "task-rule" | "task-rdate" => {
            if !body.contains("BEGIN:VTODO") || body.contains("DUE:") || body.contains("DTEND:") {
                return Err("GET fabricated task timing".into());
            }
            driver
                .put_master(driver.b.user, tag, &body, Put::Rejected(404))
                .await?;
            driver.put_master(user, tag, &body, Put::Unchanged).await?;
            driver
                .put_master(user, tag, &body, Put::Rejected(412))
                .await?;
            let (fresh, etag) = driver.get_master().await?;
            let extra = fresh.replace(
                EXDATE,
                "EXDATE:20261202T090000Z\r\nRDATE:20261203T090000Z\r\nEXDATE:20261203T090000Z\r\n",
            );
            driver
                .put_master(user, Some(&etag), &extra, Put::Rejected(409))
                .await?;
            driver
                .put_master(
                    user,
                    Some(&etag),
                    &fresh.replace(EXDATE, ""),
                    Put::Rejected(409),
                )
                .await?;
            if label == "task-rdate" {
                // A detached cancellation can preserve an existing exclusion
                // without manufacturing a due date or a hidden live move.
                let cancel = fresh.replace(EXDATE, "").replace(
                    "END:VCALENDAR",
                    "BEGIN:VTODO\r\nUID:roundtrip\r\nRECURRENCE-ID:20261202T090000Z\r\n\
                     STATUS:CANCELLED\r\nEND:VTODO\r\nEND:VCALENDAR",
                );
                driver
                    .put_master(user, Some(&etag), &cancel, Put::Unchanged)
                    .await?;
            }
            Ok(())
        }
        "moved-task" | "moved-rdate" => {
            if body.contains("RECURRENCE-ID") || body.contains("SUMMARY:Moved") {
                return Err("expected an unprojected detached occurrence".into());
            }
            driver
                .put_master(user, tag, &body, Put::Rejected(409))
                .await?;
            // Supplying an explicit cancellation while converting a hidden
            // series to an RRULE VEVENT cannot authorize deleting its move.
            let converted = body
                .replace("VTODO", "VEVENT")
                .replace(RDATE, RULE)
                .replace("END:VCALENDAR", "BEGIN:VEVENT\r\nUID:roundtrip\r\n\
                    RECURRENCE-ID:20261202T090000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR");
            driver
                .put_master(user, tag, &converted, Put::Rejected(409))
                .await
        }
        "moved-invalid" => {
            let slot = "RECURRENCE-ID:20261202T090000Z";
            if !body.contains(slot) {
                return Err("missing original detached slot".into());
            }
            let append = |fields: &str| {
                body.replace(
                    "END:VCALENDAR",
                    &format!(
                        "BEGIN:VEVENT\r\nUID:roundtrip\r\n{fields}\r\nEND:VEVENT\r\nEND:VCALENDAR"
                    ),
                )
            };
            // Each attempt uses the same valid precondition. A failed parse
            // cannot rotate the tag, erase a move or publish a notification.
            for invalid in [
                body.replace(slot, "RECURRENCE-ID:bad"),
                body.replace(slot, &format!("{slot}\r\n{slot}")),
                body.replace(EXDATE, "EXDATE:20261202T090000Z,bad\r\n"),
                body.replace(
                    slot,
                    &format!("{slot}\r\nATTENDEE;ROLE=UNKNOWN:mailto:room@example.test"),
                ),
                body.replace(
                    RULE,
                    &format!(
                        "{RULE}ATTENDEE;ROLE=CHAIR;role=OPT-PARTICIPANT:mailto:a@example.test\r\n"
                    ),
                ),
                append("DTSTART:20261201T090000Z\r\nDURATION:PT1H"),
                append("RECURRENCE-ID:20261202T100000+0100\r\nSTATUS:CANCELLED"),
            ] {
                driver
                    .put_master(user, tag, &invalid, Put::Rejected(400))
                    .await?;
            }
            driver.put_master(user, tag, &body, Put::Unchanged).await
        }
        "moved-event" => {
            if !body.contains("RECURRENCE-ID:20261202T090000Z") || !body.contains("SUMMARY:Moved") {
                return Err("GET omitted a visible move".into());
            }
            driver.put_master(user, tag, &body, Put::Unchanged).await?;
            let (fresh, current) = driver.get_master().await?;
            let tag = Some(current.as_str());
            for hidden in [fresh.replace(RULE, RDATE), fresh.replace("VEVENT", "VTODO")] {
                driver
                    .put_master(user, tag, &hidden, Put::Rejected(409))
                    .await?;
                driver
                    .put_master(
                        user,
                        None,
                        &hidden.replace("UID:roundtrip", "UID:create"),
                        Put::Rejected(409),
                    )
                    .await?;
            }
            let (master, _) = fresh
                .split_once("END:VEVENT\r\nBEGIN:VEVENT")
                .ok_or("missing move")?;
            let omitted = format!("{master}END:VEVENT\r\nEND:VCALENDAR\r\n");
            driver
                .put_master(user, tag, &omitted, Put::Rejected(409))
                .await?;
            let cancel = omitted.replace(
                "END:VCALENDAR",
                "BEGIN:VEVENT\r\nUID:roundtrip\r\n\
                RECURRENCE-ID:20261202T090000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR",
            );
            driver.put_master(user, tag, &cancel, Put::CancelMove).await
        }
        "mixed" => {
            let mixed = body.replace(EXDATE, &format!("{EXDATE}EXDATE:20261203T090000Z\r\n"));
            driver.put_master(user, tag, &mixed, Put::AddExdate).await?;
            let (fresh, current) = driver.get_master().await?;
            driver
                .put_master(user, Some(&current), &fresh, Put::Unchanged)
                .await
        }
        _ => Err("unknown roundtrip fixture".into()),
    }
}
