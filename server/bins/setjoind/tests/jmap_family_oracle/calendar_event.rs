use super::*;

impl<'a> Call<'a> {
    // Fixed instants and scores from the synthetic schedules, independent of
    // the SQL projection. Matching the entire document rejects extra fields.
    fn availability(&self) -> Result<Answer<'a>> {
        let time = |at: &str| format!("2020-06-{at}:00+00:00");
        let span = |start: &str, end: &str| json!({"start":time(start),"end":time(end)});
        let known =
            |index: usize, busy: Vec<Value>| json!({"index":index,"state":"known","busy":busy});
        let unknown = |index: usize| json!({"index":index,"state":"unknown"});
        let window = |start: &str, end: &str, people: Vec<Value>| json!({"start":time(start),"end":time(end),"people":people});
        let slot = |index: usize, start: &str, end: &str, score: f64, minutes: i32| {
            json!({"windowIndex":index,"start":time(start),"end":time(end),"score":score,
                   "contiguousFreeMinutes":minutes,"conflictCount":0})
        };
        let mut duration = 30;
        let mut windows = Vec::new();
        let mut slots = Vec::new();
        match self.case.kind {
            "availability-ranked" | "availability-mixed" => {
                let first = known(0, vec![span("15T09:00", "15T09:15")]);
                let busy = vec![span("15T09:15", "15T09:30")];
                let people = if self.case.kind == "availability-ranked" {
                    slots = vec![
                        slot(0, "15T09:45", "15T10:15", 70.0, 75),
                        slot(0, "15T10:00", "15T10:30", 70.0, 75),
                        slot(0, "15T10:15", "15T10:45", 70.0, 75),
                        slot(0, "15T09:30", "15T10:00", 61.7, 75),
                    ];
                    vec![first, known(1, busy), known(2, vec![])]
                } else {
                    vec![
                        first,
                        known(1, vec![]),
                        unknown(2),
                        known(3, busy),
                        unknown(4),
                    ]
                };
                windows.push(window("15T09:00", "15T10:45", people));
            }
            "availability-self" => {
                windows.push(window("15T23:45", "16T00:15", vec![known(0, vec![])]));
                slots.push(slot(0, "15T23:45", "16T00:15", 53.3, 30));
            }
            "availability-unknown" | "availability-revoked" => {
                let peer = if self.step == Step::Setup && self.case.kind == "availability-revoked" {
                    slots.push(slot(0, "15T09:45", "15T10:15", 70.0, 30));
                    known(1, vec![])
                } else {
                    unknown(1)
                };
                windows.push(window("15T09:45", "15T10:15", vec![known(0, vec![]), peer]));
            }
            "availability-later" => {
                windows.push(window(
                    "15T09:00",
                    "15T17:00",
                    vec![
                        known(0, vec![]),
                        known(1, vec![span("15T09:00", "15T17:00")]),
                    ],
                ));
                windows.push(window(
                    "16T09:45",
                    "16T10:15",
                    vec![known(0, vec![]), known(1, vec![])],
                ));
                slots.push(slot(1, "16T09:45", "16T10:15", 70.0, 30));
            }
            "availability-max" => {
                duration = 90;
                let mut people = vec![known(0, vec![])];
                people.extend((1..=32).map(unknown));
                for (start, end) in [
                    ("15T00:00", "16T02:00"),
                    ("16T02:00", "16T03:30"),
                    ("17T12:00", "17T13:30"),
                    ("18T12:00", "18T13:30"),
                    ("19T12:00", "19T13:30"),
                    ("20T12:00", "20T13:30"),
                    ("22T22:30", "23T00:00"),
                ] {
                    windows.push(window(start, end, people.clone()));
                }
            }
            "availability-prefix" => {
                windows.push(window("16T12:00", "16T17:00", vec![known(0, vec![])]));
                windows.push(window("17T09:30", "17T10:15", vec![known(0, vec![])]));
                slots.push(slot(1, "17T09:45", "17T10:15", 70.0, 45));
                slots.push(slot(1, "17T09:30", "17T10:00", 61.7, 45));
                let clock = |n: usize| format!("16T{:02}:{:02}", 12 + n / 4, 15 * (n % 4));
                for (n, score) in [
                    53.3, 53.3, 53.3, 45.0, 45.0, 45.0, 45.0, 36.7, 36.7, 36.7, 36.7, 28.3, 28.3,
                    28.3, 28.3, 20.0, 20.0, 20.0,
                ]
                .into_iter()
                .enumerate()
                {
                    slots.push(slot(0, &clock(n), &clock(n + 2), score, 300));
                }
            }
            _ => return Err("no availability expectation for this case".into()),
        }
        self.ok(
            json!({"accountId":self.fx.a.mailbox.to_string(),"durationMinutes":duration,
                       "windows":windows,"slots":slots}),
        )
    }

    pub(super) fn calendar_event(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let fx = self.fx;
        let account = fx.a.mailbox.to_string();
        let seed = &fx.seeds;
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "CalendarEvent/get" => "ids must be an array of strings",
                "CalendarEvent/query" => "limit must be an integer",
                "CalendarEvent/changes" => "sinceState must be a string",
                "CalendarEvent/set" => "destroy must be an array of strings",
                "CalendarEvent/import" => "ics is required",
                "CalendarEvent/freeBusy" => "invalid userIds[0]",
                "CalendarEvent/queryFreeSlots" => "at least one userId is required",
                "CalendarEvent/queryAvailability" => "Invalid availability request",
                "CalendarEvent/rsvp" => "status must be accepted, tentative, or declined",
                "CalendarEvent/counter" => "start and end are required",
                "CalendarEvent/getShared" => "ownerEmail is required",
                "CalendarEvent/setOccurrence" => "scope must be this, following, or series",
                "CalendarEvent/resourceList" => {
                    return self.fail("accountNotFound", 400, "invalid accountId")
                }
                "CalendarEvent/sendUpdate" => "invalid eventId",
                _ => return Err("missing argument rule".into()),
            });
        }
        match self.method {
            "CalendarEvent/get" | "CalendarEvent/query" => {
                let own = e.original(
                    "calendar_events",
                    json!({"id":seed[1],"calendar_id":seed[0],"uid":"uid-own-1"}),
                )?;
                let id = seed[1].to_string();
                if self.method == "CalendarEvent/query" {
                    return self.ok(
                        json!({"accountId":account,"state":"1","canCalculateChanges":false,
                        "position":0,"total":1,"ids":[id]}),
                    );
                }
                self.ok(json!({"accountId":account,"state":"1","list":[{
                    "id":id,"calendarId":seed[0].to_string(),"uid":"uid-own-1","title":"Own event",
                    "start":own["start_at"],"end":own["end_at"],"status":"confirmed","isAllDay":false,
                    "timeZone":null,"description":null,"location":null,"color":null,"freeBusyStatus":"busy","privacy":"public",
                    "recurrenceRule":null,"recurrenceId":null,"recurrenceOverrides":null,"valarm":null,
                    "attendees":[],"organizer":null,"isMeeting":false,"meetingUrl":null
                }],"notFound":[seed[3].to_string()]}))
            }

            "CalendarEvent/changes" => {
                if self.case.kind == "state-mismatch" {
                    return self.changes(json!([]), 0);
                }
                let event = e.original(
                    "calendar_events",
                    json!({"calendar_id":seed[0],"uid":"uid-changes-delta"}),
                )?;
                self.changes(json!([generated_id(&event)?.to_string()]), 1)
            }
            "CalendarEvent/set" if self.args.get("create").is_some() => {
                let key = if self.step == Step::Setup { "d1" } else { "c1" };
                let args = &self.args["create"][key];
                let uid = args["uid"].as_str().unwrap();
                let title = args["title"].as_str().unwrap();
                let start = utc(&args["start"])?;
                let end = utc(&args["end"])?;
                let invited = args["attendees"]
                    .as_array()
                    .is_some_and(|list| !list.is_empty());
                let id = e.new_event(
                    fx.a.mailbox,
                    seed[0],
                    uid,
                    title,
                    &start,
                    &end,
                    false,
                    invited,
                )?;
                if invited {
                    let attendee = json!({"event_id":id,"email":"guest@static.test"});
                    let row = e.committed("event_attendees", attendee.clone())?;
                    e.insert(
                        "event_attendees",
                        attendee,
                        json!({"id":generated_id(&row)?,"name":"Guest",
                        "role":"required","status":"needs-action","rsvp":true}),
                    )?;
                }
                e.calendar_push(fx.a.mailbox, seed[0], Some(id), "event_created")?;
                // This method's created map has scalar IDs, not creation
                // objects, so it does not contribute a separate createdIds.
                self.ok(json!({"accountId":account,"oldState":"0","newState":"1",
                    "created":{key:id.to_string()},"notCreated":{}}))
            }
            "CalendarEvent/set" => {
                let patch = &self.args["update"][seed[1].to_string()];
                let mut fields = json!({"title":patch["title"]});
                if patch.get("status").is_some() {
                    fields["status"] = json!("tentative");
                }
                let seq = e.edit_event(fx.a.mailbox, seed[0], seed[1], fields, true)?;
                e.calendar_push(fx.a.mailbox, seed[0], Some(seed[1]), "event_updated")?;
                let mut result = json!({"accountId":account,"oldState":(seq-1).to_string(),"newState":seq.to_string(),
                    "updated":[seed[1]],"notUpdated":{}});
                if self.args.get("destroy").is_some() {
                    e.delete(
                        "calendar_events",
                        json!({"calendar_id":seed[0],"id":seed[2],"uid":"uid-del-1"}),
                    )?;
                    let next = e.journal(
                        fx.a.mailbox,
                        "CalendarEvent",
                        seed[2],
                        "destroyed",
                        Some((seed[0], "uid-del-1")),
                    )?;
                    e.calendar_push(fx.a.mailbox, seed[0], Some(seed[2]), "event_destroyed")?;
                    result["oldState"] = json!(seq.to_string());
                    result["newState"] = json!(next.to_string());
                    result["destroyed"] = json!([seed[2]]);
                    result["notDestroyed"] = json!({"bad-id":{"type":"notFound"}});
                }
                self.ok(result)
            }
            "CalendarEvent/import" => {
                let repeated = self.step == Step::Repeat;
                if !repeated {
                    let id = e.new_event(
                        fx.a.mailbox,
                        seed[0],
                        "ics-import-1@static.test",
                        "Imported sync",
                        "2026-11-24T09:00:00+00:00",
                        "2026-11-24T10:00:00+00:00",
                        false,
                        false,
                    )?;
                    e.calendar_push(fx.a.mailbox, seed[0], Some(id), "event_created")?;
                    e.journal(fx.a.mailbox, "CalendarEvent", 0, "resync", None)?;
                }
                self.ok(json!({"accountId":account,"imported":i32::from(!repeated),"skipped":i32::from(repeated),"errors":{}}))
            }
            "CalendarEvent/resourceList" => {
                let probe = self.step == Step::Setup;
                let name = if probe {
                    "MgrEmailProbe"
                } else {
                    "Conf Room A"
                };
                let room =
                    e.original("calendars", json!({"mailbox_id":fx.f.mailbox,"name":name}))?;
                self.ok(json!({"accountId":account,"list":[{
                    "id":generated_id(&room)?.to_string(),"email":e.mailbox(fx.f.mailbox)?["email"],
                    "name":name,"resourceType":"room","capacity":if probe{4}else{8},"bookingPolicy":"auto-accept"
                }]}))
            }
            "CalendarEvent/getShared" => {
                let mut list = vec![];
                for (id, title) in [(seed[1], "Shared public event"), (seed[2], "Busy")] {
                    let row =
                        e.original("calendar_events", json!({"calendar_id":seed[0],"id":id}))?;
                    list.push(json!({"id":id.to_string(),"calendarId":seed[0].to_string(),"isReadOnly":true,
                        "start":row["start_at"],"end":row["end_at"],"isAllDay":false,"timeZone":null,"status":"confirmed",
                        "title":title,"location":null,"description":null,"recurrenceRule":null}));
                }
                self.ok(json!({"accountId":fx.a.user.to_string(),"ownerEmail":e.mailbox(fx.f.mailbox)?["email"],"list":list}))
            }
            "CalendarEvent/queryAvailability" => self.availability(),
            // This path takes mailbox IDs despite the parameter name.
            // User IDs are in a distinct range from both mailbox IDs.
            "CalendarEvent/freeBusy" => {
                self.ok(json!([
                    {"userId":fx.a.mailbox.to_string(),"state":"known","intervals":[{
                        "start":"2026-11-22T10:00:00+00:00","end":"2026-11-22T11:00:00+00:00","status":"busy"
                    }]},
                    {"state":"unknown","intervals":null}
                ]))
            }
            // #923: a past Monday with midpoint 00:00 UTC. Adjacent meetings
            // leave 30 minutes. A midnight start blocks the last 15 minutes
            // and costs one conflict penalty under the legacy score contract.
            "CalendarEvent/queryFreeSlots" if self.case.kind == "midnight-adjacent" => {
                self.ok(json!([{
                    "start":"2020-06-15T23:45:00+00:00","end":"2020-06-16T00:15:00+00:00",
                    "score":-13.3,"conflictCount":0,"contiguousFreeMinutes":30
                }]))
            }
            "CalendarEvent/queryFreeSlots" if self.case.kind == "midnight-busy" => {
                self.ok(json!([{
                    "start":"2020-06-15T23:45:00+00:00","end":"2020-06-16T00:15:00+00:00",
                    "score":-48.3,"conflictCount":1,"contiguousFreeMinutes":15
                }]))
            }
            "CalendarEvent/queryFreeSlots" if self.case.kind == "working-hours-cutoff" => {
                self.ok(json!([]))
            }
            "CalendarEvent/queryFreeSlots" => {
                // Empty Monday, 09:00–17:00 UTC, five 30-minute candidates at
                // 15-minute intervals. The two nearest 10:00 rank first.
                let slot = |start: &str, end: &str, score: f64| {
                    json!({
                    "start":format!("2020-06-15T{start}:00+00:00"),"end":format!("2020-06-15T{end}:00+00:00"),
                    "score":score,"conflictCount":0,"contiguousFreeMinutes":480})
                };
                self.ok(json!([
                    slot("09:45", "10:15", 70.0),
                    slot("10:00", "10:30", 70.0),
                    slot("09:00", "09:30", 61.7),
                    slot("09:15", "09:45", 61.7),
                    slot("09:30", "10:00", 61.7)
                ]))
            }
            "CalendarEvent/rsvp" => {
                // The default fixture actor has no matching meeting address.
                // RSVP returns a method payload, while counter maps to a problem.
                let delegate = self.args.get("onBehalfOf").is_some();
                if !delegate {
                    return self.ok(json!({"type":"notFound","description":"Attendee not found for this event"}));
                }
                let mailbox = fx.f.mailbox;
                let email = &e.mailbox(mailbox)?["email"];
                let status = "tentative";
                // RSVP updates participation and journal state, never organizer SEQUENCE.
                let seq = e.edit_event(mailbox, seed[0], seed[1], json!({}), true)?;
                e.patch(
                    "event_attendees",
                    json!({"event_id":seed[1],"id":seed[2],"email":email}),
                    json!({"status":status}),
                )?;
                e.notify(
                    format!("calendar:{mailbox}"),
                    json!({"event":"rsvp","event_id":seed[1],"attendee":email,"status":status}),
                );
                self.ok(json!({"accountId":mailbox.to_string(),"oldState":(seq-1).to_string(),"newState":seq.to_string(),"updated":seed[1]}))
            }
            "CalendarEvent/counter" => self.fail("forbidden", 500, "access denied"),
            "CalendarEvent/setOccurrence" => {
                let detached = self.args["scope"] == "this";
                if !detached && self.step == Step::Repeat {
                    // An identical series patch returns the existing state without a write or push.
                    let key = json!({"id":seed[0],"mailbox_id":fx.a.mailbox});
                    let calendar = e.original("calendars", key)?;
                    return self.ok(json!({
                        "ok":true,"eventId":seed[1].to_string(),"scope":"series",
                        "newState":calendar["jmap_state"].to_string(),"invitePayload":null
                    }));
                }
                let patch = if detached {
                    json!({"exdate":["2026-11-23T10:00:00+00:00"]})
                } else {
                    json!({"title":"Series standup","sequence":1})
                };
                e.edit_event(fx.a.mailbox, seed[0], seed[1], patch, !detached)?;
                let id = if detached {
                    e.new_event(
                        fx.a.mailbox,
                        seed[0],
                        "uid-rec-1",
                        "Moved standup",
                        "2026-11-23T10:00:00+00:00",
                        "2026-11-23T10:30:00+00:00",
                        true,
                        false,
                    )?
                } else {
                    seed[1]
                };
                let state = e.calendar_push(fx.a.mailbox, seed[0], Some(id), "event_updated")?;
                self.ok(
                    json!({"ok":true,"eventId":id.to_string(),"scope":self.args["scope"],
                    "newState":state.to_string(),"invitePayload":null}),
                )
            }
            "CalendarEvent/sendUpdate" => {
                let event = e.original(
                    "calendar_events",
                    json!({"id":seed[1],"calendar_id":seed[0]}),
                )?;
                let sequence = event["sequence"].as_i64().unwrap() + 1;
                e.edit_event(
                    fx.a.mailbox,
                    seed[0],
                    seed[1],
                    json!({"sequence":sequence}),
                    true,
                )?;
                e.calendar_push(fx.a.mailbox, seed[0], Some(seed[1]), "event_updated")?;
                self.ok(json!({"eventId":seed[1].to_string(),"uid":"uid-send-upd-1","organizerEmail":e.mailbox(fx.a.mailbox)?["email"],
                    "organizerName":"Alice","title":"Updated Sync","description":null,"location":null,
                    "start":event["start_at"],"end":event["end_at"],"allDay":false,"timezone":null,"status":"confirmed",
                    "sequence":sequence,"rrule":null,"meetingUrl":null,"attendees":[{"email":"guest@static.test",
                        "name":"Guest","role":"required","participationStatus":"needs-action","expectReply":true}]}))
            }
            _ => Err(format!("unknown calendar event call {}", self.method).into()),
        }
    }
}

fn utc(value: &Value) -> Result<String> {
    Ok(format!(
        "{}+00:00",
        value
            .as_str()
            .and_then(|s| s.strip_suffix('Z'))
            .ok_or("expected UTC input")?
    ))
}

impl Effects {
    #[allow(clippy::too_many_arguments)]
    fn new_event(
        &mut self,
        mailbox: i64,
        calendar: i64,
        uid: &str,
        title: &str,
        start: &str,
        end: &str,
        detached: bool,
        invited: bool,
    ) -> Result<i64> {
        let key = json!({"calendar_id":calendar,"uid":uid,"recurrence_override":detached.then_some(start)});
        let row = self.committed("calendar_events", key.clone())?;
        let id = generated_id(&row)?;
        let timestamp = self.stamp(&row["created_at"])?;
        let text = (uid == "ics-import-1@static.test").then_some("");
        let organizer = if invited {
            self.mailbox(mailbox)?
        } else {
            Value::Null
        };
        self.insert("calendar_events",key,json!({"id":id,"component_type":"VEVENT","title":title,"description":text,"location":text,"rrule":text,
            "start_at":start,"end_at":end,"all_day":false,"timezone":(!detached).then_some("UTC"),"status":"confirmed",
            "transp":"OPAQUE","classification":"PUBLIC","is_meeting":invited,
            "organizer_email":organizer["email"],"organizer_name":organizer["display_name"],
            "sequence":i32::from(detached),"jmap_state":1,
            "parent_event_uid":detached.then_some(uid),"etag":fresh_etag(&Value::Null,&row)?,
            "created_at":timestamp,"updated_at":timestamp}))?;
        self.journal(
            mailbox,
            "CalendarEvent",
            id,
            "created",
            Some((calendar, uid)),
        )?;
        Ok(id)
    }
    fn edit_event(
        &mut self,
        mailbox: i64,
        calendar: i64,
        id: i64,
        mut patch: Value,
        bump: bool,
    ) -> Result<i64> {
        let key = json!({"calendar_id":calendar,"id":id});
        let row = self.committed("calendar_events", key.clone())?;
        let old = self.original("calendar_events", key.clone())?;
        patch["updated_at"] = self.stamp(&row["updated_at"])?;
        patch["etag"] = fresh_etag(&old, &row)?;
        if bump {
            patch["jmap_state"] = json!(old["jmap_state"].as_i64().unwrap() + 1);
        }
        self.patch("calendar_events", key, patch)?;
        self.journal(
            mailbox,
            "CalendarEvent",
            id,
            "updated",
            Some((calendar, old["uid"].as_str().unwrap())),
        )
    }
}
