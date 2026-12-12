//! Compare full owner and peer rows, the JMAP changes feed and the work
//! submitted for the first subscription fetch. Generated identifiers must bind
//! to the right resource on the wire, in the journal and in linked rows.
use super::{sha, World, BOOKER, REQUEST_ID};
use crate::calendar_mail_checks::{increment, row, scoped, Reply, Window};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check::row_mut;
use tokio_postgres::Client;

impl World {
    pub(super) async fn snapshot(&self, c: &Client) -> Result<Value, BoxError> {
        let boxes = [self.a.mailbox, self.b.mailbox];
        let mut state = json!({});
        for (key,sql) in [
            ("pages","SELECT to_jsonb(p)::text FROM booking_pages p WHERE mailbox_id=ANY($1) ORDER BY id"),
            ("requests","SELECT to_jsonb(r)::text FROM booking_requests r WHERE mailbox_id=ANY($1) ORDER BY id"),
            ("calendars","SELECT to_jsonb(c)::text FROM calendars c WHERE mailbox_id=ANY($1) ORDER BY id"),
            ("events","SELECT to_jsonb(e)::text FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id WHERE c.mailbox_id=ANY($1) ORDER BY e.id"),
            ("attendees","SELECT to_jsonb(a)::text FROM event_attendees a JOIN calendar_events e ON a.event_id=e.id JOIN calendars c ON c.id=e.calendar_id WHERE c.mailbox_id=ANY($1) ORDER BY a.id"),
            ("journal","SELECT to_jsonb(j)::text FROM jmap_changes_journal j WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype,state_seq,entity_id"),
            ("states","SELECT to_jsonb(e)::text FROM jmap_entity_state e WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype"),
            ("mailboxes","SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id"),
        ]{
            state[key]=Value::Array(scoped(c,sql,&boxes).await?);
        }
        state["subs"]=Value::Array(scoped(c,"SELECT to_jsonb(s)::text FROM calendar_subscriptions s WHERE user_id=ANY($1) ORDER BY id",&[self.a.user,self.b.user]).await?);
        Ok(state)
    }
}

#[derive(Default)]
pub(super) struct Changes {
    pub receipt: Option<&'static str>,
    pub events: Vec<Value>,
    pub bells: Vec<String>,
    pub kick: Option<(i64, i64, String)>,
}

pub(super) struct Call<'a> {
    pub w: &'a World,
    pub route: &'a str,
    pub case: &'a str,
    pub fault: Option<&'a str>,
    pub window: &'a Window,
    pub after: &'a Value,
}

fn items(list: &mut Value) -> Result<&mut Vec<Value>, BoxError> {
    list.as_array_mut()
        .ok_or_else(|| "expected list of PostgreSQL rows".into())
}

fn remove(rows: &mut Value, id: i64) -> Result<(), BoxError> {
    let _ = row(rows, "id", &json!(id))?;
    items(rows)?.retain(|v| v["id"] != id);
    Ok(())
}

fn fresh_id(new: &Value, floor: i64) -> Result<i64, BoxError> {
    new["id"]
        .as_i64()
        .filter(|n| *n > floor)
        .ok_or_else(|| "invalid generated ID".into())
}

fn digest(value: &Value) -> Result<&str, BoxError> {
    value
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or_else(|| "malformed digest".into())
}

pub(super) fn validate_token(raw: &str) -> Result<(), BoxError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    if URL_SAFE_NO_PAD.decode(raw)?.len() != 32 {
        return Err("wrong booking token size".into());
    }
    Ok(())
}

impl Call<'_> {
    pub(super) fn verify(
        &self,
        reply: &Reply,
        s: &mut Value,
        changes: &mut Changes,
    ) -> Result<(), BoxError> {
        let w = self.w;
        let other = self.case == "cross-tenant";
        let body = match self.route {
            "pages-list" => w.pages(s, other)?,
            "pages-put" => {
                changes.receipt = Some("booking_page_upsert");
                self.upsert_page(s)?
            }
            "pages-delete" => {
                changes.receipt = Some("booking_page_delete");
                remove(&mut s["pages"], w.page_off)?;
                json!({"deleted":w.page_off.to_string()})
            }
            "public-meta" => w.meta(),
            "public-slots" => w.slots(),
            "public-book" => {
                if self.case != "honeypot" {
                    self.book(s)?;
                }
                json!({"ok":true,"verificationSent":true})
            }
            "public-confirm" => self.confirm(s, reply, changes)?,
            "public-cancel" => self.cancel(s, changes)?,
            "free-busy" => return w.busy(self.case, reply),
            "subs-list" => w.subscriptions(other),
            "subs-create" => {
                let new = self.subscribe(s, changes)?;
                return reply.json(REQUEST_ID, 201, &new, &[]);
            }
            "subs-delete" => {
                remove(&mut s["subs"], w.sub_a)?;
                remove(&mut s["calendars"], 953001)?;
                changes.receipt = Some("subscription_delete");
                // Unsubscribe uses the user command. journal_op and
                // journal_resync skip a delta without mailbox scope. Check
                // that both entity counters and the full journal stay fixed.
                return reply.api(REQUEST_ID, 204, None, &[]);
            }
            _ => return Err("unknown calendar case".into()),
        };
        reply.json(REQUEST_ID, 200, &body, &[])
    }

    fn upsert_page(&self, s: &mut Value) -> Result<Value, BoxError> {
        let w = self.w;
        if self.case == "update" {
            let id = json!(w.page_a);
            let page = row_mut(&mut s["pages"], "id", &id)?;
            page["enabled"] = json!(false);
            page["title"] = json!("Renamed page");
            page["updated_at"] = self
                .window
                .stamp(&row(&self.after["pages"], "id", &id)?["updated_at"])?;
            return Ok(json!({"id":w.page_a.to_string()}));
        }
        let new = row(&self.after["pages"], "slug", &json!("cal1-new-page"))?;
        let id = fresh_id(new, 960000)?;
        let created = self.window.stamp(&new["created_at"])?;
        let week = (1..=5)
            .map(|day| json!({"dow":day,"start":"09:00","end":"17:00"}))
            .collect::<Vec<_>>();
        items(&mut s["pages"])?.push(json!({
            "id":id,"mailbox_id":w.a.mailbox,"slug":"cal1-new-page","title":"New page","description":null,
            "duration_minutes":45,"buffer_minutes":0,"max_per_day":8,"min_notice_minutes":120,"max_advance_days":60,
            "availability":week,"questions":[],"timezone":"Europe/Berlin","enabled":true,"created_at":created,"updated_at":created
        }));
        Ok(json!({"id":id.to_string()}))
    }

    fn book(&self, s: &mut Value) -> Result<(), BoxError> {
        let w = self.w;
        let page = if self.case == "unicode-title" {
            w.page_uni
        } else {
            w.page_a
        };
        let saved = row(&self.after["requests"], "page_id", &json!(page))?;
        let created = self.window.stamp(&saved["created_at"])?;
        let stamp: jiff::Timestamp = created.as_str().unwrap().parse()?;
        let expiry: jiff::Timestamp = saved["verify_expires_at"]
            .as_str()
            .ok_or("missing expiry")?
            .parse()?;
        if expiry != stamp + jiff::SignedDuration::from_hours(24) {
            return Err("wrong booking verification window".into());
        }
        // The digest is checked against the confirmation link in the delivered mail.
        items(&mut s["requests"])?.push(json!({
            "id":fresh_id(saved,990000)?,"mailbox_id":w.a.mailbox,"page_id":page,"event_id":null,
            "booker_email":BOOKER,"booker_name":"Booker One","answers":{"q1":"Roadmap","extra":"<x>"},
            "slot_start":format!("{}T10:00:00+00:00",w.d),"slot_end":format!("{}T11:00:00+00:00",w.d),
            "created_ip":"127.0.0.1","created_at":created,"status":"pending","verify_expires_at":saved["verify_expires_at"],
            "verify_token_hash":digest(&saved["verify_token_hash"])?,"cancel_token_hash":null
        }));
        Ok(())
    }

    fn confirm(
        &self,
        s: &mut Value,
        reply: &Reply,
        changes: &mut Changes,
    ) -> Result<Value, BoxError> {
        let w = self.w;
        let data = setjoin_http_wire::input::parse_json::<Value>(&reply.body)?;
        let token = data["cancelToken"]
            .as_str()
            .ok_or("confirmation missing cancellation token")?;
        validate_token(token)?;
        let page = if self.case == "unicode-title" {
            w.page_uni
        } else {
            w.page_a
        };
        let title = row(&s["pages"], "id", &json!(page))?["title"]
            .as_str()
            .ok_or("missing page title")?
            .to_owned();
        let new = row(&self.after["events"], "calendar_id", &json!(w.cal_a))?;
        let id = fresh_id(new, 980000)?;
        let uid = new["uid"].as_str().ok_or("missing event UID")?;
        if !uuid_v4(uid) {
            return Err("wrong event UID format".into());
        }
        let created = self.window.stamp(&new["created_at"])?;
        let booking = row_mut(&mut s["requests"], "page_id", &json!(page))?;
        booking["status"] = json!("confirmed");
        booking["verify_token_hash"] = json!(format!(
            "used:{}",
            booking["verify_token_hash"].as_str().unwrap()
        ));
        booking["cancel_token_hash"] = json!(sha(token));
        booking["event_id"] = json!(id);
        let event = json!({
            "id":id,"calendar_id":w.cal_a,"uid":uid,"component_type":"VEVENT",
            "title":format!("{title} \u{2014} Booker One"),"description":"Topic\n","location":null,"url":null,
            "start_at":booking["slot_start"],"end_at":booking["slot_end"],"all_day":false,"timezone":"UTC",
            "priority":null,"percent_complete":null,"completed_at":null,"due_at":null,"rrule":null,"rdate":null,
            "exdate":null,"recurrence_id":null,"status":"confirmed","transp":"OPAQUE","is_meeting":true,
            "meeting_url":null,"organizer_email":w.email_a,"organizer_name":w.display,"sequence":0,"valarm":null,
            "jmap_state":1,"etag":digest(&new["etag"])?,"created_at":created,"updated_at":created,
            "parent_event_uid":null,"recurrence_override":null,"classification":"PUBLIC","color":null
        });
        items(&mut s["events"])?.push(event);
        let attendee = row(&self.after["attendees"], "event_id", &json!(id))?;
        items(&mut s["attendees"])?.push(
            json!({"id":fresh_id(attendee,0)?,"event_id":id,"email":BOOKER,
            "name":"Booker One","role":"required","status":"accepted","rsvp":false}),
        );
        // The event create and the organizer update are two journal writes.
        self.journal(s, w.a.mailbox, "CalendarEvent", json!(id), "created")?;
        self.journal(s, w.a.mailbox, "CalendarEvent", json!(id), "updated")?;
        self.calendar_change(s, changes, id, "event_created")?;
        Ok(json!({"ok":true,"cancelToken":token}))
    }

    fn cancel(&self, s: &mut Value, changes: &mut Changes) -> Result<Value, BoxError> {
        let w = self.w;
        let request = row_mut(&mut s["requests"], "page_id", &json!(w.page_a))?;
        request["status"] = json!("cancelled");
        request["cancel_token_hash"] = json!(format!(
            "used:{}",
            request["cancel_token_hash"].as_str().unwrap()
        ));
        let id = request["event_id"].as_i64().ok_or("missing booked event")?;
        row_mut(&mut s["events"], "id", &json!(id))?["status"] = json!("cancelled");
        self.journal(s, w.a.mailbox, "CalendarEvent", json!(id), "updated")?;
        self.calendar_change(s, changes, id, "event_updated")?;
        Ok(json!({"cancelled":true}))
    }

    fn calendar_change(
        &self,
        s: &mut Value,
        changes: &mut Changes,
        id: i64,
        kind: &str,
    ) -> Result<(), BoxError> {
        let w = self.w;
        let cal_id = json!(w.cal_a);
        let cal = row_mut(&mut s["calendars"], "id", &cal_id)?;
        increment(&mut cal["jmap_state"])?;
        if self.fault == Some("double-bump") {
            increment(&mut cal["jmap_state"])?;
        }
        cal["updated_at"] = self
            .window
            .stamp(&row(&self.after["calendars"], "id", &cal_id)?["updated_at"])?;
        self.journal(s, w.a.mailbox, "Calendar", cal_id, "updated")?;
        if self.fault != Some("no-notify") {
            changes
                .events
                .push(json!({"event":kind,"event_id":id,"calendar_id":w.cal_a}));
        }
        changes
            .bells
            .push(format!("mailbox:{}:0:Calendar", w.a.mailbox));
        Ok(())
    }

    fn subscribe(&self, s: &mut Value, changes: &mut Changes) -> Result<Value, BoxError> {
        let w = self.w;
        let who = if self.case == "cross-tenant" {
            &w.b
        } else {
            &w.a
        };
        let name = match self.case {
            "long-name" => "n".repeat(200),
            "webcal" => "<My> feed".into(),
            "cross-tenant" => "Mine".into(),
            _ => "Team".into(),
        };
        let feed = if self.case == "webcal" {
            "https://feeds.example.org/c.ics?a=1&b=2"
        } else {
            "https://feeds.example.org/c.ics"
        };
        let last = |key: &str| {
            self.after[key]
                .as_array()
                .and_then(|v| v.last())
                .ok_or("missing subscription row")
        };
        let cal = last("calendars")?;
        let sub = last("subs")?;
        let calendar = fresh_id(cal, 970000)?;
        let id = fresh_id(sub, 1000000)?;
        let ts = self.window.stamp(&cal["created_at"])?;
        items(&mut s["calendars"])?.push(json!({
            "id":calendar,"mailbox_id":who.mailbox,"name":name,"color":"#6366f1","timezone":"UTC",
            "description":null,"is_default":false,"is_shared":false,"ical_feed_url":null,"jmap_state":0,
            "resource_type":"personal","booking_policy":"auto-accept","capacity":null,"created_at":ts,"updated_at":ts
        }));
        items(&mut s["subs"])?.push(json!({
            "id":id,"user_id":who.user,"calendar_id":calendar,"url":feed,"etag":null,"last_modified":null,
            "refresh_interval_minutes":15,"last_fetch_at":ts,"last_status":"pending","last_error":null,
            "created_at":ts,"updated_at":ts
        }));
        self.journal(s, who.mailbox, "Calendar", json!(calendar), "created")?;
        changes.kick = Some((id, calendar, feed.to_owned()));
        changes.receipt = Some("subscription_create");
        Ok(json!({"id":id,"calendarId":calendar.to_string(),"status":"pending","url":feed}))
    }

    fn journal(
        &self,
        s: &mut Value,
        mailbox: i64,
        kind: &str,
        id: Value,
        op: &str,
    ) -> Result<(), BoxError> {
        let states = items(&mut s["states"])?;
        let key = |r: &Value| r["mailbox_id"] == mailbox && r["datatype"] == kind;
        if !states.iter().any(key) {
            states.push(json!({"mailbox_id":mailbox,"datatype":kind,"seq":0}));
            states.sort_by_key(|r| (r["mailbox_id"].as_i64(), r["datatype"].to_string()));
        }
        let state = states.iter_mut().find(|r| key(r)).unwrap();
        let seq = increment(&mut state["seq"])?;
        let change = self.after["journal"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| key(r) && r["state_seq"] == seq)
            .ok_or_else(|| format!("missing {kind} journal record for {op}"))?;
        let stamp = self.window.stamp(&change["created_at"])?;
        let (calendar, uid) = if kind == "CalendarEvent" && !id.is_null() {
            let event = row(&s["events"], "id", &id)?;
            (event["calendar_id"].clone(), event["uid"].clone())
        } else {
            (Value::Null, Value::Null)
        };
        let journal = items(&mut s["journal"])?;
        journal.push(
            json!({"mailbox_id":mailbox,"datatype":kind,"state_seq":seq,"entity_id":id,"op":op,
            "collection_id":calendar,"resource_uid":uid,"created_at":stamp,"imap_uid":null}),
        );
        journal.sort_by_key(|r| {
            (
                r["mailbox_id"].as_i64(),
                r["datatype"].to_string(),
                r["state_seq"].as_i64(),
            )
        });
        Ok(())
    }
}

fn uuid_v4(uid: &str) -> bool {
    uid.len() == 36
        && uid.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}
