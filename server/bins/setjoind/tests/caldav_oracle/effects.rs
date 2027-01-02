use super::{checks::Call, BoxError, Driver, CAL};
use crate::calendar_mail_checks::{increment, row, scoped};
use crate::dav_checks::Delta;
use serde_json::{json, Value};
use setjoin_conformance::check::row_mut;

impl Driver<'_> {
    pub(super) async fn snapshot(&self) -> Result<Value, BoxError> {
        let boxes = [self.a.mailbox, self.b.mailbox];
        let mut state = json!({});
        for (key,sql) in [
            ("mailboxes","SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id"),
            ("calendars","SELECT to_jsonb(c)::text FROM calendars c WHERE mailbox_id=ANY($1) ORDER BY id"),
            ("events","SELECT to_jsonb(e)::text FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id WHERE c.mailbox_id=ANY($1) ORDER BY e.id"),
            ("attendees","SELECT to_jsonb(a)::text FROM event_attendees a JOIN calendar_events e ON a.event_id=e.id JOIN calendars c ON c.id=e.calendar_id WHERE c.mailbox_id=ANY($1) ORDER BY a.id"),
            ("zones","SELECT to_jsonb(z)::text FROM vt_timezone z JOIN calendars c ON c.id=z.calendar_id WHERE c.mailbox_id=ANY($1) ORDER BY z.calendar_id,z.tzid"),
            ("queue","SELECT to_jsonb(q)::text FROM outbound_queue q WHERE mailbox_id=ANY($1) OR mailbox_id IS NULL ORDER BY id"),
            ("states","SELECT to_jsonb(s)::text FROM jmap_entity_state s WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype"),
            ("journal","SELECT to_jsonb(j)::text FROM jmap_changes_journal j WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype,state_seq,entity_id"),
        ]{
            state[key]=Value::Array(scoped(self.owner,sql,&boxes).await?);
        }
        Ok(state)
    }
}

fn new_id(row: &Value, floor: i64) -> Result<i64, BoxError> {
    row["id"]
        .as_i64()
        .filter(|id| *id > floor)
        .ok_or_else(|| "invalid generated resource ID".into())
}
fn etag(row: &Value) -> Result<&str, BoxError> {
    row["etag"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or_else(|| "invalid generated event ETag".into())
}
fn items(list: &mut Value) -> Result<&mut Vec<Value>, BoxError> {
    list.as_array_mut()
        .ok_or_else(|| "expected database row array".into())
}

// A changing occurrence runs as the worker-owned SECURITY DEFINER. Its
// triggers journal the master's EXDATE update, any detached row change,
// then the calendar bump. Journal defaults share the validated SQL now().
pub(super) fn occurrence_journal(
    expected: &mut Value,
    mailbox: i64,
    master: i64,
    uid: &str,
    stamp: &Value,
    detached: Option<(i64, &str)>,
) -> Result<(), BoxError> {
    let mut changes = vec![("CalendarEvent", master, "updated")];
    if let Some((id, op)) = detached {
        changes.push(("CalendarEvent", id, op));
    }
    changes.push(("Calendar", CAL, "updated"));
    for (datatype, entity, op) in changes {
        let counters = items(&mut expected["states"])?;
        let key = |row: &Value| row["mailbox_id"] == mailbox && row["datatype"] == datatype;
        // On creation the invoker's master insert can leave the first
        // CalendarEvent counter for bump_entity_state to initialize.
        if datatype == "CalendarEvent"
            && matches!(detached, Some((_, "created")))
            && !counters.iter().any(key)
        {
            counters.push(json!({"mailbox_id":mailbox, "datatype":datatype, "seq":0}));
            counters.sort_by_key(|row| (row["mailbox_id"].as_i64(), row["datatype"].to_string()));
        }
        let counter = counters
            .iter_mut()
            .find(|row| key(row))
            .ok_or_else(|| format!("missing seeded {datatype} counter"))?;
        let seq = increment(&mut counter["seq"])?;
        let event = datatype == "CalendarEvent";
        items(&mut expected["journal"])?.push(json!({
            "mailbox_id":mailbox, "datatype":datatype, "state_seq":seq,
            "entity_id":entity, "op":op, "created_at":stamp,
            "collection_id":event.then_some(CAL), "resource_uid":event.then_some(uid),
            "imap_uid":null
        }));
    }
    items(&mut expected["journal"])?.sort_by_key(|row| {
        (
            row["mailbox_id"].as_i64(),
            row["datatype"].to_string(),
            row["state_seq"].as_i64(),
            row["entity_id"].as_i64(),
        )
    });
    Ok(())
}

impl Call<'_> {
    /// Master commands and occurrence changes both advance the calendar
    /// counter and wake subscribers. Only the latter also journal here.
    fn changed(
        &self,
        state: &mut Value,
        delta: &mut Delta,
        event: i64,
        kind: &str,
    ) -> Result<(), BoxError> {
        let calendar = row_mut(&mut state["calendars"], "id", &json!(CAL))?;
        increment(&mut calendar["jmap_state"])?;
        let saved = row(&self.after["calendars"], "id", &json!(CAL))?;
        calendar["updated_at"] = self.window.stamp(&saved["updated_at"])?;
        delta
            .events
            .push(json!({"calendar_id":CAL,"event_id":event,"event":kind}));
        delta
            .bells
            .push(format!("mailbox:{}:0:Calendar", self.a.mailbox));
        Ok(())
    }

    pub(super) fn put(
        &self,
        state: &mut Value,
        delta: &mut Delta,
    ) -> Result<(u16, String), BoxError> {
        let updating = matches!(self.label, "update" | "repeat" | "client-update");
        let client = self.label.starts_with("client");
        let timed = super::roundtrip::timed_move(self.label);
        let uid = if timed.is_some() {
            "roundtrip"
        } else if client {
            "cal4-client"
        } else {
            "cal4-write"
        };
        let title = match self.label {
            "client-create" => "Real client round trip",
            "client-update" => "Real client updated",
            _ => "CAL4 write",
        };
        if updating {
            let event = row_mut(&mut state["events"], "uid", &json!(uid))?;
            let id = event["id"].as_i64().ok_or("event id")?;
            let saved = row(&self.after["events"], "id", &json!(id))?;
            let tag = etag(saved)?;
            if event["etag"] == tag {
                return Err("event ETag did not change on PUT".into());
            }
            event["title"] = json!(title);
            event["description"] = json!("");
            event["location"] = json!("");
            event["timezone"] = json!("UTC");
            event["rrule"] = Value::Null;
            event["etag"] = json!(tag);
            event["updated_at"] = self.window.stamp(&saved["updated_at"])?;
            increment(&mut event["jmap_state"])?;
            self.changed(state, delta, id, "event_updated")?;
            return Ok((204, format!("\"{tag}\"")));
        }
        let new = row(&self.after["events"], "recurrence_override", &Value::Null)?;
        let id = new_id(new, 9942700)?;
        let tag = etag(new)?;
        let stamp = self.window.stamp(&new["created_at"])?;
        let recurring =
            timed.is_some() || matches!(self.label, "recurring" | "recurrence-parameters");
        let todo = matches!(self.label, "todo" | "todo-date");
        let mut event = json!({
            "id":id,"calendar_id":CAL,"uid":uid,"title":title,"component_type":if todo {"VTODO"} else {"VEVENT"},
            "description":"","location":"","url":null,"start_at":"2100-01-02T10:00:00+00:00",
            "end_at":"2100-01-02T11:00:00+00:00","all_day":self.label=="todo-date","timezone":"UTC",
            "priority":null,"percent_complete":null,"completed_at":null,
            "due_at":(self.label=="todo-date").then_some("2100-01-03T00:00:00+00:00"),
            "rrule":if recurring{"FREQ=DAILY;COUNT=3"}else{""},"rdate":null,"exdate":null,"recurrence_id":null,
            "status":if todo{"needs-action"}else{"confirmed"},"transp":"OPAQUE","is_meeting":false,"meeting_url":null,
            "organizer_email":null,"organizer_name":null,"sequence":0,"valarm":null,"jmap_state":1,
            "etag":tag,"created_at":stamp,"updated_at":stamp,"parent_event_uid":null,"recurrence_override":null,
            "classification":"PUBLIC","color":null
        });
        self.changed(state, delta, id, "event_created")?;
        if self.label == "todo-date" {
            event["start_at"] = json!("2100-01-02T00:00:00+00:00");
            event["end_at"] = Value::Null;
        }
        if self.label == "attendees" {
            // The create reducer resolves the authenticated primary identity.
            let mailbox = row(&state["mailboxes"], "id", &json!(self.a.mailbox))?;
            event["is_meeting"] = json!(true);
            event["organizer_email"] = mailbox["email"].clone();
            event["organizer_name"] = json!("cal4-owner");
            let mut previous = 0;
            for (email, name, role, status, rsvp) in [
                ("guest@example.test", "Guest", "required", "accepted", true),
                (
                    "member@example.test",
                    "Team Member",
                    "required",
                    "needs-action",
                    true,
                ),
                (
                    "room@example.test",
                    "Room",
                    "resource",
                    "needs-action",
                    false,
                ),
            ] {
                let attendee = row(&self.after["attendees"], "email", &json!(email))?;
                previous = new_id(attendee, previous)?;
                items(&mut state["attendees"])?
                    .push(json!({"event_id":id,"id":previous,"name":name,
                       "email":email,"role":role,"status":status,"rsvp":rsvp}));
            }
        }
        if recurring {
            let instant = if let Some(case) = &timed {
                event["start_at"] = json!(format!("{}T09:00:00+00:00", case.first));
                event["end_at"] = json!(format!("{}T10:00:00+00:00", case.first));
                event["rrule"] = json!("FREQ=DAILY;COUNT=2");
                format!("{}T09:00:00+00:00", case.day)
            } else {
                "2100-01-03T10:00:00+00:00".to_owned()
            };
            let patch = row(
                &self.after["events"],
                "recurrence_override",
                &json!(instant),
            )?;
            let ex_id = new_id(patch, id)?;
            let ex_tag = etag(patch)?;
            if ex_tag == tag {
                return Err("override and master share an ETag".into());
            }
            let created = self.window.stamp(&patch["created_at"])?;
            let mut exception = event.clone();
            exception["id"] = json!(ex_id);
            exception["created_at"] = created.clone();
            exception["updated_at"] = created;
            exception["parent_event_uid"] = json!(uid);
            exception["recurrence_override"] = json!(instant);
            if let Some(case) = timed {
                exception["start_at"] = json!(case.start);
                exception["end_at"] = json!(case.end);
                exception["timezone"] = json!(case.zone);
                exception["transp"] = json!(case.transp);
            } else {
                exception["start_at"] = json!("2100-01-03T12:00:00+00:00");
                exception["end_at"] = json!("2100-01-03T13:00:00+00:00");
            }
            exception["title"] = json!("Changed occurrence");
            exception["etag"] = json!(ex_tag);
            exception["rrule"] = Value::Null;
            exception["sequence"] = json!(1);
            event["updated_at"] = self.window.stamp(&new["updated_at"])?;
            event["exdate"] = json!([instant]);
            self.changed(state, delta, ex_id, "event_updated")?;
            occurrence_journal(
                state,
                self.a.mailbox,
                id,
                uid,
                &stamp,
                Some((ex_id, "created")),
            )?;
            if self.label == "recurring" {
                event["exdate"] = json!([instant, "2100-01-04T10:00:00+00:00"]);
                self.changed(state, delta, id, "event_destroyed")?;
                occurrence_journal(state, self.a.mailbox, id, uid, &stamp, None)?;
            }
            items(&mut state["events"])?.extend([event, exception]);
        } else {
            items(&mut state["events"])?.push(event);
        }
        Ok((201, format!("\"{tag}\"")))
    }

    pub(super) fn delete(&self, state: &mut Value, delta: &mut Delta) -> Result<(), BoxError> {
        let uid = if self.label == "client" {
            "cal4-client"
        } else {
            "cal4-delete"
        };
        let event = row(&state["events"], "uid", &json!(uid))?;
        let id = event["id"].as_i64().ok_or("missing event ID")?;
        items(&mut state["events"])?.retain(|e| e["id"] != id);
        self.changed(state, delta, id, "event_destroyed")
    }

    pub(super) fn create_calendar(
        &self,
        state: &mut Value,
        delta: &mut Delta,
    ) -> Result<i64, BoxError> {
        let mailbox = self.a.mailbox;
        let (name, color, description, timezone) = match self.label {
            "properties" => (
                "Team travel",
                "#01a9cf",
                Some("Rail & ferry"),
                "Asia/Shanghai",
            ),
            "fallback-name" => ("new", "#3b82f6", None, "UTC"),
            _ => ("New CAL4 calendar", "#3b82f6", None, "UTC"),
        };
        let new = row(&self.after["calendars"], "name", &json!(name))?;
        let id = new_id(new, 995000)?;
        let stamp = self.window.stamp(&new["created_at"])?;
        items(&mut state["calendars"])?.push(json!({"id":id,"mailbox_id":mailbox,"name":name,
            "color":color,"description":description,"timezone":timezone,"is_default":false,
            "is_shared":false,"ical_feed_url":null,"jmap_state":1,"created_at":stamp,"updated_at":stamp,
            "resource_type":"personal","booking_policy":"auto-accept","capacity":null}));
        // MKCALENDAR has a mailbox capability. Both the insert and the
        // subsequent state bump belong to its change stream.
        for op in ["created", "updated"] {
            let counter = items(&mut state["states"])?
                .iter_mut()
                .find(|s| s["datatype"] == "Calendar" && s["mailbox_id"] == mailbox)
                .ok_or("missing calendar counter")?;
            let seq = increment(&mut counter["seq"])?;
            items(&mut state["journal"])?.push(json!({"mailbox_id":mailbox,"datatype":"Calendar",
                "state_seq":seq,"entity_id":id,"op":op,"created_at":stamp,
                "collection_id":null,"resource_uid":null,"imap_uid":null}));
        }
        items(&mut state["journal"])?.sort_by_key(|j| {
            (
                j["mailbox_id"].as_i64(),
                j["datatype"].to_string(),
                j["state_seq"].as_i64(),
            )
        });
        delta
            .events
            .push(json!({"event":"calendar_created","event_id":null,"calendar_id":id}));
        delta.bells.push(format!("mailbox:{mailbox}:0:Calendar"));
        Ok(id)
    }
}
